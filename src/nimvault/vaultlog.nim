## The vault log: a signed, append-only record of every ciphertext file under
## `.vault/`.
##
## A record signs one entry. Nothing in the record format signs the set of
## entries, or says which of two validly signed versions of an entry is the
## later one, so a copy of the repository that puts an older payload and its
## older record back, or drops an entry whole, still verifies. The log closes
## that: each write appends one leaf per file it changed, `put` with the
## SHA-256 of the file or `del`, and signs a checkpoint over the RFC 9162
## root of all leaves (see `tlog`). The latest leaf of a path is what the file
## must hash to, and a machine remembers the last checkpoint it verified, so a
## log that got shorter or changed an old leaf is refused. A file no leaf
## names is refused as well, unless it is what a writer with no secret key
## leaves: an unsigned `a/` fragment and its payload. A second copy of an old
## record under a new name therefore does not load.
##
## There is one log per writer, under `.vault/log/<writer>/`, and a writer
## appends only to its own. Two machines that both write therefore never
## touch the same file, and each log only ever grows. A Lamport clock in
## every leaf orders the leaves of different writers (Lamport, CACM 1978,
## doi:10.1145/359545.359563): a write stamps its leaves one above the
## highest clock in any log it can see. A checkout is one writer whatever
## branch it is on, so two branches that both write from one checkout give
## that writer two histories, and what it remembers holds for one of them.
##
## On disk a log is `seg/000000`, `seg/000001`, ... with 256 leaves each,
## `tail` with the rest, and `checkpoint`. A full segment is never written
## again, and `tail` stays under 256 lines, so an append costs a few hundred
## bytes however long the history is. The leaves name files and hashes and
## nothing else: no entry path and no plaintext digest.
##
## The checkpoint is a C2SP signed note. Its one signature line carries a
## signature by the vault's own signer (a gpg detached signature, an ssh
## signature, or for `signer = none` the SHA-256 of the text), under the
## signed-note type byte 0xff that the specification keeps for types it does
## not assign.

import std/[os, strutils, strformat, tables, sets, algorithm, sysrand, times]
import ./gpg, ./crypto, ./lock, ./tlog
from ./age import sshSign, sshVerify

const
  MaxClock* = 9_007_199_254_740_992
    ## 2^53. A leaf with a higher clock says nothing, so no leaf can push
    ## the clock to where the next write would overflow.
  MaxOwnSigs = 4
    ## The most signature lines of a checkpoint that may come from keys of
    ## this vault. A writer signs once.
  LinkMark* = "link"
    ## What `diskState` holds for a symbolic link. It is no SHA-256, so a
    ## link never matches a leaf.
  LogDirName* = "log"
  SegDirName = "seg"
  TailName = "tail"
  CheckpointName* = "checkpoint"
  LeafVersion = "1"
  OriginPrefix* = "nimvault.invalid/log/"
    ## `.invalid` is reserved (RFC 2606), so no log on a real host shares
    ## this origin. The writer id follows.
  BlobIndexFile = "blob-index"
  SigGpg = "nimvault/gpg"
  SigSsh = "nimvault/ssh"
  SigNone = "nimvault/none"

type
  LogLeaf* = object
    clock*: int       ## Lamport clock of the write that appended the leaf
    time*: int64      ## Unix seconds, for the reader; nothing orders by it
    put*: bool        ## false removes the path
    hash*: string     ## SHA-256 of the file, lower-case hex; empty for `del`
    path*: string     ## relative to `.vault/`
  WriterLog* = object
    writer*: string
    origin*: string
    leaves*: seq[string]   ## the leaves the checkpoint signs, in order
    trailing*: int         ## leaves on disk past the signed size
    root*: string
  LogChange* = tuple[path, hash: string]
    ## An empty hash removes the path.
  LogDrift* = tuple[changed, missing, revived, stray, unlogged: seq[string]]
    ## `changed`: the file differs from its latest `put`. `missing`: the log
    ## has a `put` and the file is gone. `revived`: the latest leaf is a
    ## `del` and the file is there. `stray`: no leaf names the file, and it
    ## is not what a writer with no secret key leaves. `unlogged`: no leaf
    ## names the file, and it is an unsigned `a/` fragment or the payload of
    ## one.
  Pin = tuple[size: int, root: string]
  VaultLog* = object
    enabled*: bool
    writers*: seq[WriterLog]
    state*: Table[string, string]   ## path -> hash of its latest `put`
    removed*: HashSet[string]       ## paths whose latest leaf is a `del`
    before*: Table[string, string]  ## what was on disk when the command began
    clock*: int                     ## the highest clock in any log
    outer: ref Exception            ## what was being handled when it began

proc logDir*(repo: string): string =
  repo / ".vault" / LogDirName

proc logEnabled*(repo: string): bool =
  ## A vault has a log when the directory is there. `nimvault log init`
  ## makes it.
  dirExists(logDir(repo))

proc writerDir(repo, writer: string): string =
  logDir(repo) / writer

proc originFor*(writer: string): string =
  OriginPrefix & writer

proc isHexOf(s: string, n: int): bool =
  if s.len != n:
    return false
  for c in s:
    if c notin {'0'..'9', 'a'..'f'}:
      return false
  true

proc isWriterId*(s: string): bool =
  isHexOf(s, 16)

proc loggable(path: string): bool =
  ## A leaf is one line of at most 65535 bytes with the path last.
  if path.len == 0 or path.len > 4096:
    return false
  for c in path:
    if c < ' ' or c == '\x7f':
      return false
  true

proc leafLine*(l: LogLeaf): string =
  LeafVersion & " " & $l.clock & " " & $l.time & " " &
    (if l.put: "put " & l.hash else: "del -") & " " & l.path

proc parseLeaf*(line: string): tuple[ok: bool, leaf: LogLeaf] =
  ## A leaf of a version this reader does not know is not an error: it stays
  ## in the tree and says nothing about any file.
  let f = line.split(' ', maxsplit = 5)
  if f.len != 6 or f[0] != LeafVersion:
    return
  var leaf = LogLeaf(path: f[5])
  try:
    leaf.clock = parseInt(f[1])
    leaf.time = parseBiggestInt(f[2])
  except ValueError:
    return
  if leaf.clock < 1 or leaf.clock > MaxClock or not loggable(leaf.path):
    return
  if f[3] == "put" and isHexOf(f[4], 64):
    leaf.put = true
    leaf.hash = f[4]
  elif f[3] == "del" and f[4] == "-":
    leaf.put = false
  else:
    return
  (true, leaf)

# --- what this machine remembers ---

proc stateRoot(): string =
  let forced = getEnv("NIMVAULT_STATE_DIR")
  if forced.len > 0:
    return forced
  let xdg = getEnv("XDG_STATE_HOME")
  if xdg.len > 0: xdg / "nimvault"
  else: getHomeDir() / ".local" / "state" / "nimvault"

proc stateDir(repo: string): string =
  ## One directory per vault, keyed like the vault lock: by the real path.
  stateRoot() / splitFile(lockPath(repo)).name[0 ..< 16]

proc ensureStateDir(repo: string): string =
  result = stateDir(repo)
  createDir(parentDir(result))
  ensureOwnerDir(result)

proc writeAtomic(path, content: string) =
  ## Write a new regular file and rename it over `path`. A symbolic link
  ## that a checkout planted at either name is replaced and never written
  ## through: `prepareOwnedFile` removes one at the temporary name, and
  ## `rename` replaces one at the destination.
  let tmp = path & ".tmp"
  prepareOwnedFile(tmp)
  writeFile(tmp, content)
  syncPath(tmp)
  renameReplace(tmp, path)
  syncParentDir(path)

proc writeState(repo, name, content: string): bool =
  ## Keep `content` under `name` in this checkout's state directory. False
  ## when the directory cannot be written, as with a read-only home.
  try:
    writeAtomic(ensureStateDir(repo) / name, content)
    true
  except CatchableError:
    false

proc localWriter*(repo: string, create = true): string =
  ## This checkout's writer id. It is local and random, so two checkouts of
  ## one vault, on one machine or two, never append to the same log.
  let path = stateDir(repo) / "writer"
  if fileExists(path):
    let id = readFile(path).strip()
    if isWriterId(id):
      return id
  if not create:
    return ""
  var buf: array[8, byte]
  if not urandom(buf):
    nvRaise("FATAL: cannot read random bytes for a log writer id")
  for b in buf:
    result.add(toHex(int(b), 2).toLowerAscii())
  if not writeState(repo, "writer", result & "\n"):
    nvRaise(&"FATAL: cannot keep a vault log writer id under {stateDir(repo)}")

proc pinsPath(repo: string): string =
  stateDir(repo) / "pins"

proc readPins(repo: string): Table[string, Pin] =
  ## The size and root of each log as this machine last verified it.
  let path = pinsPath(repo)
  if not fileExists(path):
    return
  for line in lines(path):
    let f = line.strip().split(' ')
    if f.len != 3 or not isWriterId(f[0]):
      continue
    let root = unb64(f[2])
    if not root.ok or root.raw.len != HashLen:
      continue
    try:
      result[f[0]] = (parseInt(f[1]), root.raw)
    except ValueError:
      continue

proc writePins(repo: string, pins: Table[string, Pin]) =
  var ids: seq[string] = @[]
  for id in pins.keys:
    ids.add(id)
  ids.sort()
  var content = ""
  for id in ids:
    content.add(id & " " & $pins[id].size & " " & b64(pins[id].root) & "\n")
  if not writeState(repo, "pins", content):
    # A check on a machine with a read-only home still verifies every
    # signature. What it cannot do is compare with an earlier run.
    stderr.writeLine(&"warning: cannot write {stateDir(repo)}; this " &
                     "checkout will not notice a vault log that goes back")

proc readClock(repo: string): int =
  ## The highest clock this checkout has seen in a log that verified. It
  ## outlives the pins: a log that is started again continues from it.
  let path = stateDir(repo) / "clock"
  if not fileExists(path):
    return 0
  try:
    result = parseInt(readFile(path).strip())
  except CatchableError:
    result = 0
  if result < 0 or result > MaxClock:
    result = 0

proc noteClock(repo: string, clock: int) =
  if clock > readClock(repo):
    discard writeState(repo, "clock", $clock & "\n")

proc forgetPins*(repo: string) =
  ## Drop what this machine remembers of the logs. The next load trusts
  ## whatever verifies then.
  let path = pinsPath(repo)
  if fileExists(path):
    removeFile(path)

# --- signing ---

proc keyIdFor(name, kind, signer: string): string =
  ## Four bytes that tell signature lines of one name apart. The signed-note
  ## recommendation is a hash over the name, a type byte and the public key;
  ## under type 0xff the type identifier follows the byte, and the signer is
  ## named as the vault config names it.
  sha256Raw(name, "\n", "\xff", kind, "\n", signer)[0 ..< 4]

proc signCheckpoint(cfg: GpgConfig, text, origin: string): NoteSig =
  let signer = cfg.effectiveSigner
  if signer == "none":
    return NoteSig(name: origin, keyId: keyIdFor(origin, SigNone, ""),
                   sig: sha256Raw(text))
  if signer != "ssh" and signer != "gpg":
    nvRaise(&"FATAL: unknown signer: {cfg.signer}")
  if signer == "gpg" and cfg.usesAge:
    nvRaise("FATAL: " & AgeGpgSigner)
  let work = privateWorkDir()
  try:
    let path = work / "checkpoint"
    writeFile(path, text)
    if signer == "ssh":
      sshSign(cfg, path)
      result = NoteSig(name: origin,
                       keyId: keyIdFor(origin, SigSsh, cfg.signerIdentity),
                       sig: readFile(path & ".sig"))
    else:
      let fpr = signingKey(cfg)
      result = NoteSig(name: origin, keyId: keyIdFor(origin, SigGpg, fpr),
                       sig: gpgDetachSign(cfg, path))
  finally:
    discardPrivate(work)

proc knownKeyIds(cfg: GpgConfig, origin: string): seq[string] =
  ## The key id of every key the config lets sign a checkpoint of `origin`.
  case cfg.effectiveSigner
  of "none":
    result.add(keyIdFor(origin, SigNone, ""))
  of "ssh":
    result.add(keyIdFor(origin, SigSsh, cfg.signerIdentity))
  else:
    for fpr in vaultSigners(cfg):
      result.add(keyIdFor(origin, SigGpg, fpr))

proc verifyCheckpointSig(cfg: GpgConfig, text: string, sigs: seq[NoteSig],
                         origin, what: string) =
  ## The config decides how a checkpoint must be signed; the note does not.
  ## A known key is a name and a key id together. A line under another name
  ## or id is skipped, as the signed-note rules ask for an unknown key. Every
  ## line from a known key must verify, and there must be one.
  let signer = cfg.effectiveSigner
  if signer notin ["gpg", "ssh", "none"]:
    nvRaise(&"FATAL: unknown signer: {cfg.signer}")
  if signer == "gpg" and cfg.usesAge:
    nvRaise("FATAL: " & AgeGpgSigner)
  let failed = &"FATAL: signature verification failed for {what}:\n  "
  let known = knownKeyIds(cfg, origin)
  var mine: seq[NoteSig] = @[]
  for s in sigs:
    if s.name == origin and s.keyId in known:
      mine.add(s)
  if mine.len == 0:
    nvRaise(failed & "no signature line is from a signer in .vault/config", 2)
  if mine.len > MaxOwnSigs:
    nvRaise(failed & &"{mine.len} signature lines carry a key of this vault", 2)
  for s in mine:
    if signer == "none":
      if s.sig != sha256Raw(text):
        nvRaise(failed & "the digest line does not match the text", 2)
      continue
    let work = privateWorkDir()
    try:
      let path = work / "checkpoint"
      writeFile(path, text)
      writeFile(path & ".sig", s.sig)
      if signer == "ssh":
        sshVerify(cfg, path, text)
      else:
        gpgVerifyDetached(cfg, path & ".sig", path, what)
    except NimvaultError as problem:
      nvRaise(failed & problem.msg, 2)
    finally:
      discardPrivate(work)

# --- reading ---

proc segName(n: int): string =
  intToStr(n, 6)

proc readLogFile(path, what: string): string =
  ## A log file is a regular file. Through a symbolic link a reader would
  ## take some other file for the log.
  if symlinkExists(path):
    nvRaise(&"FATAL: {what}: {path.extractFilename} is a symbolic link", 2)
  readFile(path)

proc readLeafFile(path, what: string): seq[string] =
  let data = readLogFile(path, what)
  if data.len == 0:
    return
  if not data.endsWith("\n"):
    nvRaise(&"FATAL: {what}: {path.extractFilename} does not end in a newline", 2)
  data[0 ..< data.len - 1].split('\n')

proc diskLeaves(repo, writer: string): seq[string] =
  ## Every leaf on disk, signed or not, in order.
  let dir = writerDir(repo, writer)
  let what = &"vault log {writer}"
  let segDir = dir / SegDirName
  var n = 0
  while fileExists(segDir / segName(n)):
    let part = readLeafFile(segDir / segName(n), what)
    if part.len != TileWidth:
      nvRaise(&"FATAL: {what}: segment {n} holds {part.len} leaves, not {TileWidth}", 2)
    result.add(part)
    inc n
  if dirExists(segDir):
    # A segment past a gap is a file nothing reads. Refuse it: skipping it
    # would let a later append reuse its number.
    var count = 0
    for kind, path in walkDir(segDir):
      if kind == pcFile and not path.endsWith(".tmp"):
        inc count
    if count != n:
      nvRaise(&"FATAL: {what}: the segments are not consecutive", 2)
  if fileExists(dir / TailName):
    let tail = readLeafFile(dir / TailName, what)
    if tail.len >= TileWidth:
      nvRaise(&"FATAL: {what}: the tail holds {tail.len} leaves", 2)
    result.add(tail)

proc prefixRoot(hashes: seq[string], n: int): string =
  if n <= 0: treeRoot(newSeq[string]())
  else: treeRoot(hashes.toOpenArray(0, n - 1))

proc loadWriter(repo: string, cfg: GpgConfig, writer: string, pin: Pin,
                pinned: bool): WriterLog =
  let dir = writerDir(repo, writer)
  let what = &"vault log {writer}"
  let cpPath = dir / CheckpointName
  if not fileExists(cpPath):
    nvRaise(&"FATAL: {what} has no checkpoint", 2)
  let note = parseNote(readLogFile(cpPath, what))
  if not note.ok:
    nvRaise(&"FATAL: {what}: the checkpoint is not a signed note", 2)
  let parsed = parseCheckpoint(note.text)
  if not parsed.ok:
    nvRaise(&"FATAL: {what}: the checkpoint text does not parse", 2)
  let cp = parsed.cp
  if cp.origin != originFor(writer):
    nvRaise(&"FATAL: {what}: the checkpoint is for {cp.origin}", 2)
  let all = diskLeaves(repo, writer)
  if cp.size > all.len:
    nvRaise(&"FATAL: {what} is cut short: the checkpoint signs {cp.size} " &
            &"leaves and {all.len} are on disk", 2)
  var hashes: seq[string] = @[]
  for i in 0 ..< cp.size:
    hashes.add(leafHash(all[i]))
  let root = treeRoot(hashes)
  if root != cp.root:
    nvRaise(&"FATAL: {what}: the leaves do not hash to the signed root", 2)
  if pinned:
    if cp.size < pin.size:
      nvRaise(&"FATAL: {what} went back from {pin.size} leaves to {cp.size}.\n" &
              "  This machine has verified the longer log. If the history " &
              "was rewritten on purpose, `nimvault log repin` accepts it.", 2)
    if prefixRoot(hashes, pin.size) != pin.root:
      nvRaise(&"FATAL: {what} no longer starts with the {pin.size} leaves " &
              "this machine verified.\n  If the history was rewritten on " &
              "purpose, `nimvault log repin` accepts it.", 2)
  # The root commits to every leaf, so a checkpoint equal to the pinned one
  # is the text this machine has already checked the signature of.
  if not (pinned and pin.size == cp.size and pin.root == cp.root):
    verifyCheckpointSig(cfg, note.text, note.sigs, cp.origin, what)
  result = WriterLog(writer: writer, origin: cp.origin, leaves: all[0 ..< cp.size],
                     trailing: all.len - cp.size, root: root)

proc writerIds(repo: string): seq[string] =
  for kind, path in walkDir(logDir(repo)):
    if kind == pcDir and isWriterId(path.extractFilename):
      result.add(path.extractFilename)
  result.sort()

proc loadVaultLog*(repo: string, cfg: GpgConfig): VaultLog =
  ## Read and verify every writer's log. Raises with exit code 2 when a log
  ## does not verify, got shorter, changed an old leaf, or is gone.
  var pins = readPins(repo)
  if not logEnabled(repo):
    if pins.len > 0:
      nvRaise("FATAL: this vault had a signed log on this machine and has " &
              "none now.\n  If it was removed on purpose, `nimvault log " &
              "repin` accepts that.", 2)
    return
  if symlinkExists(logDir(repo)):
    nvRaise("FATAL: .vault/log is a symbolic link", 2)
  result.enabled = true
  let ids = writerIds(repo)
  for w in pins.keys:
    if w notin ids:
      nvRaise(&"FATAL: vault log {w} is gone; this machine verified it at " &
              &"{pins[w].size} leaves.\n  If it was removed on purpose, " &
              "`nimvault log repin` accepts that.", 2)
  type Latest = tuple[clock: int, writer: string, index: int, put: bool, hash: string]
  var latest = initTable[string, Latest]()
  var repin = false
  for w in ids:
    let pinned = w in pins
    let wl = loadWriter(repo, cfg, w, pins.getOrDefault(w), pinned)
    if not pinned or pins[w].size != wl.leaves.len or pins[w].root != wl.root:
      pins[w] = (wl.leaves.len, wl.root)
      repin = true
    for i, line in wl.leaves:
      let p = parseLeaf(line)
      if not p.ok:
        continue
      result.clock = max(result.clock, p.leaf.clock)
      let cand: Latest = (p.leaf.clock, w, i, p.leaf.put, p.leaf.hash)
      if p.leaf.path notin latest:
        latest[p.leaf.path] = cand
      else:
        let cur = latest[p.leaf.path]
        if (cur.clock, cur.writer, cur.index) < (cand.clock, cand.writer, cand.index):
          latest[p.leaf.path] = cand
    result.writers.add(wl)
  for path, l in latest:
    if l.put:
      result.state[path] = l.hash
    else:
      result.removed.incl(path)
  if repin:
    writePins(repo, pins)
  noteClock(repo, result.clock)

proc diskState*(repo: string): Table[string, string] =
  ## SHA-256 of every file under `.vault/` the log speaks for: all of them
  ## but the plaintext `config` and `blob-index`, the log itself, and the
  ## `.tmp`, `.tmp.sig` and `.pending` files a write in progress owns. With
  ## a log nothing reads the blob-index, so one that an older version writes
  ## back is no part of the vault's state. A symbolic link is listed with
  ## `LinkMark` in place of a hash: the commands that read a payload follow
  ## one, so it must not pass as absent.
  let dir = repo / ".vault"
  if not dirExists(dir):
    return
  for path in walkDirRec(dir, yieldFilter = {pcFile, pcLinkToFile}):
    let rel = relativePath(path, dir)
    if rel == "config" or rel == BlobIndexFile or
       rel.startsWith(LogDirName & "/") or
       rel.endsWith(".tmp") or rel.endsWith(".tmp.sig") or
       rel.endsWith(".pending"):
      continue
    result[rel] = if symlinkExists(path): LinkMark else: sha256sum(path)

proc fragmentFile(rel: string): bool =
  ## `a/<name>`: an unsigned fragment of a writer with no secret key.
  rel.len > 2 and rel.startsWith("a/") and '/' notin rel[2 .. ^1]

proc fragmentPayload(rel: string, disk: Table[string, string]): bool =
  ## A payload at the top of `.vault/` whose entry is still such a fragment.
  if '/' in rel:
    return false
  let (_, id, ext) = splitFile(rel)
  ext in [".gpg", ".age"] and
    (("a/" & id & ".gpg") in disk or ("a/" & id & ".age") in disk)

proc logDrift*(log: VaultLog, disk: Table[string, string]): LogDrift =
  ## Where the files and the log disagree. `changed`, `missing` and
  ## `revived` contradict a signed leaf: an old version put back, a file
  ## dropped, a removed entry restored. `stray` and `unlogged` are files no
  ## leaf names. A signed writer logs every file it writes, so such a file
  ## is one nobody vouched for: a record under `e/` loads whatever its name
  ## is, and an old record under a new name would bring its entry back. Only
  ## the files of a writer that cannot sign are let through as `unlogged`,
  ## and a keyed load does not trust those without being told to adopt them.
  for path, hash in log.state:
    if path notin disk:
      result.missing.add(path)
    elif disk[path] != hash:
      result.changed.add(path)
  for path, hash in disk:
    if path in log.removed:
      result.revived.add(path)
    elif path notin log.state:
      if hash != LinkMark and
         (fragmentFile(path) or fragmentPayload(path, disk)):
        result.unlogged.add(path)
      else:
        result.stray.add(path)
  result.changed.sort()
  result.missing.sort()
  result.revived.sort()
  result.stray.sort()
  result.unlogged.sort()

proc contradicts*(d: LogDrift): int =
  ## How many files stop a command: the ones that contradict a signed leaf,
  ## and the ones nobody vouched for.
  d.changed.len + d.missing.len + d.revived.len + d.stray.len

# --- writing ---

proc writeWriter(repo: string, cfg: GpgConfig, writer: string,
                 leaves: seq[string]): string =
  ## Sign a checkpoint over `leaves` and put the log on disk. The signature
  ## comes first: a signer that fails leaves the log as it was. The leaves
  ## go down before the checkpoint that counts them, so a crash in between
  ## leaves a log with unsigned leaves at its end, which a reader skips and
  ## the next append replaces. Returns the root.
  let dir = writerDir(repo, writer)
  let segDir = dir / SegDirName
  for d in [logDir(repo), dir, segDir]:
    if symlinkExists(d):
      nvRaise(&"FATAL: {d} is a symbolic link; a vault log is written to " &
              "real directories only")
  var hashes: seq[string] = @[]
  for leaf in leaves:
    if leaf.len > MaxEntryLen:
      nvRaise("FATAL: a vault log leaf is longer than 65535 bytes")
    hashes.add(leafHash(leaf))
  let cp = Checkpoint(origin: originFor(writer), size: leaves.len,
                      root: treeRoot(hashes))
  let text = checkpointText(cp)
  let note = noteText(text, [signCheckpoint(cfg, text, cp.origin)])
  createDir(dir)
  let full = leaves.len div TileWidth
  if full > 0:
    createDir(segDir)
  var kept = initHashSet[string]()
  for i in 0 ..< full:
    let path = segDir / segName(i)
    kept.incl(segName(i))
    let content = leaves[i * TileWidth ..< (i + 1) * TileWidth].join("\n") & "\n"
    if symlinkExists(path) or not fileExists(path) or readFile(path) != content:
      writeAtomic(path, content)
  if dirExists(segDir):
    # Every other segment goes, whatever its number: a log that got shorter
    # leaves the higher ones behind, and one left past a gap would stop
    # every later load.
    var stale: seq[string] = @[]
    for kind, path in walkDir(segDir):
      let name = path.extractFilename
      if kind in {pcFile, pcLinkToFile} and name notin kept and
         not name.endsWith(".tmp"):
        stale.add(path)
    for path in stale:
      removeFile(path)
  let tail = leaves[full * TileWidth .. ^1]
  writeAtomic(dir / TailName, if tail.len > 0: tail.join("\n") & "\n" else: "")
  writeAtomic(dir / CheckpointName, note)
  cp.root

proc appendLeaves(repo: string, cfg: GpgConfig, log: var VaultLog,
                  changes: seq[LogChange], evenIfEmpty = false): int =
  ## Append one leaf per change to this checkout's log and sign it.
  if changes.len == 0 and not evenIfEmpty:
    return 0
  let writer = localWriter(repo)
  var mine: seq[string] = @[]
  var slot = -1
  for i, w in log.writers:
    if w.writer == writer:
      mine = w.leaves
      slot = i
  if log.clock >= MaxClock:
    nvRaise("FATAL: the vault log clock is at its limit")
  let clock = log.clock + 1
  let stamp = getTime().toUnix()
  var sorted = changes
  sorted.sort(proc (a, b: LogChange): int = cmp(a.path, b.path))
  for c in sorted:
    mine.add(leafLine(LogLeaf(clock: clock, time: stamp, put: c.hash.len > 0,
                              hash: c.hash, path: c.path)))
  let root = writeWriter(repo, cfg, writer, mine)
  let wl = WriterLog(writer: writer, origin: originFor(writer), leaves: mine,
                     trailing: 0, root: root)
  if slot >= 0:
    log.writers[slot] = wl
  else:
    log.writers.add(wl)
  if sorted.len > 0:
    log.clock = clock
  for c in sorted:
    if c.hash.len > 0:
      log.state[c.path] = c.hash
      log.removed.excl(c.path)
    else:
      log.state.del(c.path)
      log.removed.incl(c.path)
  var pins = readPins(repo)
  pins[writer] = (mine.len, root)
  writePins(repo, pins)
  noteClock(repo, log.clock)
  sorted.len

proc driftMessage(d: LogDrift): string =
  result = &"FATAL: {d.contradicts} file(s) under .vault do " &
           "not match the signed vault log:\n"
  for p in d.changed:
    result.add(&"  changed {p}\n")
  for p in d.missing:
    result.add(&"  missing {p}\n")
  for p in d.revived:
    result.add(&"  removed and back {p}\n")
  for p in d.stray:
    result.add(&"  not in the log {p}\n")
  result.add("  `nimvault check` reports this too. `nimvault log accept` " &
             "signs the files as they are:\n  after a merge you resolved by " &
             "hand, or after a command that was stopped before it\n  could " &
             "log what it wrote.")

proc beginLog*(repo: string, cfg: GpgConfig, guard = true): VaultLog =
  ## Verify the log and note what is on disk before a command changes it.
  ## With `guard`, a file that contradicts a signed leaf, or that no leaf
  ## names, stops the command: it is about to trust that file.
  let outer = getCurrentException()
  if guard and logEnabled(repo) and publicKeyOnly(cfg):
    # A writer with no secret key reads nothing the log vouches for: it
    # encrypts new files to public keys and leaves the rest alone. What it
    # would need to verify a checkpoint may not be on the machine either.
    # `finishLog` still tells it that its files are not in the log.
    result.enabled = true
    result.outer = outer
    result.before = diskState(repo)
    return
  result = loadVaultLog(repo, cfg)
  result.outer = outer
  if not result.enabled:
    return
  result.before = diskState(repo)
  if guard:
    let d = logDrift(result, result.before)
    if d.contradicts > 0:
      nvRaise(driftMessage(d), 2)

proc finishLog*(repo: string, cfg: GpgConfig, log: var VaultLog) =
  ## Append what changed while the command ran: every file that differs
  ## from what was on disk when it began. A file that was already different
  ## from the log and that did not change since is left for `check` to
  ## report. The vault lock keeps other nimvault commands out for that time
  ## and nothing else: a file that another program replaced meanwhile is
  ## signed with the rest.
  ##
  ## One more case is signed: the payload of an unsigned `a/` fragment that
  ## this command replaced with a signed `e/` record. `rotate --adopt` is the
  ## keyed writer vouching for that entry, and the payload did not change.
  if not log.enabled:
    return
  let disk = diskState(repo)
  var changes = initTable[string, string]()
  for path, hash in disk:
    if hash == LinkMark or not loggable(path):
      continue
    if log.before.getOrDefault(path) != hash and
       log.state.getOrDefault(path) != hash:
      changes[path] = hash
  for path in log.before.keys:
    if path notin disk and path in log.state:
      changes[path] = ""
  for path in log.before.keys:
    if not path.startsWith("a/") or path in disk:
      continue
    let name = path[2 .. ^1]
    if ("e/" & name) notin disk:
      continue
    if name in disk and disk[name] != LinkMark and loggable(name) and
       log.state.getOrDefault(name) != disk[name]:
      changes[name] = disk[name]
  if changes.len == 0:
    return
  if publicKeyOnly(cfg):
    # No secret key, no signature. The files stay unlogged, and a keyed
    # machine sees them as such.
    if not nvQuiet:
      stderr.writeLine(&"note: {changes.len} change(s) are not in the vault " &
                       "log; a machine with the signing key adds them with " &
                       "`nimvault rotate --adopt` or `nimvault log accept`")
    return
  var list: seq[LogChange] = @[]
  for path, hash in changes:
    list.add((path, hash))
  discard appendLeaves(repo, cfg, log, list)

proc closeLog*(repo: string, cfg: GpgConfig, log: var VaultLog) =
  ## `finishLog` for the end of a command, run from a `defer`. A command that
  ## is failing still gets its writes logged: left out, a file it rewrote
  ## would contradict the log and stop every later command. Its own error is
  ## the one to report, so a failure to sign is then only a warning. An
  ## exception that was already being handled when the command began is not
  ## the command failing.
  if getCurrentException() == log.outer:
    finishLog(repo, cfg, log)
    return
  try:
    finishLog(repo, cfg, log)
  except CatchableError as problem:
    stderr.writeLine("warning: the vault log was not updated: " & problem.msg)

proc initLog*(repo: string, cfg: GpgConfig, reset = false): int =
  ## Start a log that holds every file on disk. `reset` replaces the logs
  ## that are there: the way out when a writer's signing key has left the
  ## config and its log can no longer verify. Returns the leaves written.
  ##
  ## The checkpoint is signed before anything is written or removed, so a
  ## signer that fails leaves the vault as it was.
  if logEnabled(repo) and not reset:
    nvRaise("FATAL: this vault already has a log.\n  `nimvault log accept` " &
            "signs files the log does not match; `nimvault log init --reset` " &
            "starts the log again from what is on disk.")
  ensureVaultDir(repo)
  # The new log continues the clock of the ones it replaces. Started at 1,
  # its leaves would lose to any older log that is put back beside it.
  var floor = readClock(repo)
  if reset and logEnabled(repo):
    try:
      floor = max(floor, loadVaultLog(repo, cfg).clock)
    except CatchableError:
      discard
  var list: seq[LogChange] = @[]
  for path, hash in diskState(repo):
    if hash == LinkMark:
      nvRaise(&"FATAL: .vault/{path} is a symbolic link. The log signs " &
              "regular files only: remove it or put the file back.")
    if loggable(path):
      list.add((path, hash))
  var log = VaultLog(enabled: true, clock: floor)
  result = appendLeaves(repo, cfg, log, list, evenIfEmpty = true)
  if reset:
    let mine = localWriter(repo)
    for w in writerIds(repo):
      if w != mine:
        removeDir(writerDir(repo, w))
    var only = initTable[string, Pin]()
    only[mine] = readPins(repo).getOrDefault(mine)
    writePins(repo, only)
  # The log says what the blob-index said, signed, so the index goes once
  # the log stands.
  let index = repo / ".vault" / BlobIndexFile
  if fileExists(index):
    removeFile(index)

proc acceptChanges*(repo: string, cfg: GpgConfig,
                    only: seq[string] = @[]): seq[LogChange] =
  ## Sign the files as they are: every path where disk and log disagree, or
  ## the ones named in `only` (relative to `.vault/`). Returns what was
  ## signed, by path.
  var log = loadVaultLog(repo, cfg)
  if not log.enabled:
    nvRaise("FATAL: this vault has no log; `nimvault log init` starts one")
  let disk = diskState(repo)
  let d = logDrift(log, disk)
  let present = d.changed & d.revived & d.stray & d.unlogged
  for p in only:
    if p notin present and p notin d.missing:
      nvRaise(&"FATAL: {p} does not differ from the vault log.\n  Name " &
              "files relative to .vault/, as `nimvault log` lists them.")
    if p in disk and not loggable(p):
      nvRaise(&"FATAL: {p} cannot be logged: a leaf is one line, and this " &
              "name holds a control character or is over 4096 bytes.")
  for p in present:
    if (only.len == 0 or p in only) and disk[p] == LinkMark:
      nvRaise(&"FATAL: .vault/{p} is a symbolic link. The log signs " &
              "regular files only: remove it or put the file back.")
  for p in present:
    if (only.len == 0 or p in only) and loggable(p):
      result.add((p, disk[p]))
  for p in d.missing:
    if only.len == 0 or p in only:
      result.add((p, ""))
  result.sort(proc (a, b: LogChange): int = cmp(a.path, b.path))
  discard appendLeaves(repo, cfg, log, result)

proc acceptLog*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): int =
  ## `acceptChanges`, for a caller that wants the number of leaves written.
  acceptChanges(repo, cfg, only).len

proc exportTiles*(repo: string, cfg: GpgConfig, dest: string,
                  writer = ""): seq[string] =
  ## Write each log as a C2SP tlog-tiles tree under `dest/<writer>/`: the
  ## hash tiles, the entry bundles and the signed checkpoint. A tlog-tiles
  ## reader recomputes the root and builds inclusion and consistency proofs
  ## from those files alone. Returns the directories written.
  let log = loadVaultLog(repo, cfg)
  if not log.enabled:
    nvRaise("FATAL: this vault has no log; `nimvault log init` starts one")
  for w in log.writers:
    if writer.len > 0 and w.writer != writer:
      continue
    let root = dest / w.writer
    for (path, data) in tileFiles(w.leaves):
      createDir(parentDir(root / path))
      writeFile(root / path, data)
    createDir(root)
    writeFile(root / CheckpointName,
              readFile(writerDir(repo, w.writer) / CheckpointName))
    result.add(root)
  if writer.len > 0 and result.len == 0:
    nvRaise(&"FATAL: no vault log is named {writer}")
