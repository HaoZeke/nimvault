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
## log that got shorter or changed an old leaf is refused.
##
## There is one log per writer, under `.vault/log/<writer>/`, and a writer
## appends only to its own. Two machines that both write therefore never
## touch the same file, and each log only ever grows. A Lamport clock in
## every leaf orders the leaves of different writers (Lamport, CACM 1978,
## doi:10.1145/359545.359563): a write stamps its leaves one above the
## highest clock in any log it can see. Every clock value from 1 up is then
## in some log, and a gap says that a log is missing. Each branch has its
## own writer and pins. The lock still belongs to the checkout.
##
## All logs of a vault carry the random id of the epoch `log init` began. A
## log of another vault, or of this one before `log init --reset`, has another
## id and is refused, however valid its signature is.
##
## What the config says is not signed, and it names the signers. A checkout
## therefore also remembers the settings the logs verified under, and stops
## when they change until `nimvault log repin` accepts the change.
##
## On disk a log is `seg/000000`, `seg/000001`, ... with 256 leaves each,
## `tail` with the rest, and `checkpoint`. A full segment is never written
## again, and `tail` stays under 256 lines, so an append costs a few hundred
## bytes however long the history is. The leaves name files and hashes and
## nothing else: no entry path and no plaintext digest.
##
## The checkpoint is a C2SP signed note. The writer signs the text with
## gpg or ssh, or records a SHA-256 digest with `signer = none`. Another
## signer can endorse that text before a writer retires. The signatures
## use the signed-note type byte 0xff reserved for unassigned types.

import std/[os, strutils, strformat, tables, sets, algorithm, times]
import ./gpg, ./crypto, ./logstate, ./tlog
from ./age import sshSign, sshVerify, sshSigningKey
from ./manifest import genId, isId, isSha256, EntryDirName, AppendDirName

const
  MaxClock* = 9_007_199_254_740_992
    ## 2^53. A leaf with a higher clock does not parse, so no leaf can push
    ## the clock to where the next write would overflow.
  MaxOwnSigs = 4
    ## The most signature lines of a checkpoint that may come from keys of
    ## this vault, including endorsements.
  MaxCheckpointBytes = 65_536
  MaxLeafFileBytes = 2 * 1024 * 1024
    ## 256 leaves of the longest name stay below it. A larger file is refused
    ## before it is read.
  LinkMark* = "link"
    ## What `diskState` holds for something that is not a regular file. It is
    ## no SHA-256, so it never matches a leaf.
  LogDirName* = "log"
  SegDirName = "seg"
  TailName = "tail"
  CheckpointName* = "checkpoint"
  LeafVersion = "1"
  OriginPrefix* = "nimvault.invalid/log/"
    ## `.invalid` is reserved (RFC 2606), so no log on a real host shares
    ## this origin. The epoch id and the writer id follow.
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
    leaves*: seq[string]   ## the leaves the checkpoint signs, in order
    trailing*: int         ## leaves on disk past the signed size
    root*: string
    note: string           # exact bytes retained for an endorsement only
    signers: seq[string]   # primary fingerprints verified on those bytes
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
  Memory = object
    ## What this branch remembers of the logs it last verified.
    epoch: string
    settings: Table[string, string]   ## name in `.vault/config` -> digest
    pins: Table[string, Pin]          ## writer -> size and root
  VaultLog* = object
    enabled*: bool
    epoch*: string
    writers*: seq[WriterLog]
    state*: Table[string, string]   ## path -> hash of its latest `put`
    removed*: HashSet[string]       ## paths whose latest leaf is a `del`
    clock*: int                     ## the highest clock in any log
    gap*: int                       ## the lowest clock no leaf has, or 0
    home: LogHome                  ## the branch at the start of the call
    outer: ref Exception            ## what was being handled when it began

proc logDir*(repo: string): string =
  repo / ".vault" / LogDirName

proc logEnabled*(repo: string): bool =
  ## A vault has a log when the directory is there. `nimvault log init`
  ## makes it.
  dirExists(logDir(repo))

proc writerDir(repo, writer: string): string =
  logDir(repo) / writer

proc isWriterId*(s: string): bool =
  ## Writer directories, checkpoint origins and local pins use the same id.
  isId(s)

proc originFor*(epoch, writer: string): string =
  OriginPrefix & epoch & "/" & writer

proc parseOrigin(origin: string): tuple[ok: bool, epoch, writer: string] =
  if not origin.startsWith(OriginPrefix):
    return
  let ids = origin[OriginPrefix.len .. ^1].split('/')
  if ids.len == 2 and isId(ids[0]) and isWriterId(ids[1]):
    result = (true, ids[0], ids[1])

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
  if f[3] == "put" and isSha256(f[4]):
    leaf.put = true
    leaf.hash = f[4]
  elif f[3] == "del" and f[4] == "-":
    leaf.put = false
  else:
    return
  # One spelling only: `parseInt` also takes signs, underscores and any number
  # of leading zeros.
  (leafLine(leaf) == line, leaf)

# --- what this checkout remembers ---

proc writerAt(home: LogHome, create: bool): string =
  ## Two branches of one checkout must never fork a single writer's log.
  let path = home.dir / "writer"
  if fileExists(path):
    let id = readFile(path).strip()
    if isWriterId(id):
      return id
  if not create:
    return ""
  result = genId()
  if not home.writeState("writer", result & "\n"):
    nvRaise(&"FATAL: cannot keep a vault log writer id under {home.dir}.\n" &
            "  Set NIMVAULT_STATE_DIR to a directory that can be written.")

proc localWriter*(repo: string, create = true): string =
  writerAt(logHome(repo), create)

proc readMemory(dir: string): Memory =
  ## The file is `pins`: a line `epoch ID`, a line `config NAME DIGEST` for
  ## each setting, and a line `WRITER SIZE ROOT` for each log.
  let path = dir / "pins"
  if symlinkExists(path) or dirExists(path):
    nvRaise("FATAL: invalid local vault log checkpoints", 2)
  if not fileExists(path):
    return
  for line in lines(path):
    let f = line.strip().split(' ')
    if f.len == 2 and f[0] == "epoch" and isId(f[1]):
      result.epoch = f[1]
    elif f.len == 3 and f[0] == "config":
      result.settings[f[1]] = f[2]
    elif f.len == 3 and isWriterId(f[0]):
      let root = unb64(f[2])
      if not root.ok or root.raw.len != HashLen:
        continue
      try:
        result.pins[f[0]] = (parseInt(f[1]), root.raw)
      except ValueError:
        continue

proc writeMemory(home: LogHome, mem: Memory) =
  var content = "epoch " & mem.epoch & "\n"
  for name, digest in mem.settings:
    content.add("config " & name & " " & digest & "\n")
  for writer, pin in mem.pins:
    content.add(writer & " " & $pin.size & " " & b64(pin.root) & "\n")
  if not home.writeState("pins", content):
    # A check on a machine with a read-only home still verifies every
    # signature. What it cannot do is compare with an earlier run.
    stderr.writeLine(&"warning: cannot write {home.dir}; this " &
                     "checkout will not notice a vault log that goes back")

proc logRemembered*(repo: string): bool =
  ## Whether this branch has verified a vault log here before.
  readMemory(logHome(repo).dir).pins.len > 0

proc forgetPins(home: LogHome) =
  let path = home.dir / "pins"
  if fileExists(path):
    removeFile(path)

proc forgetLog*(repo: string) =
  ## Start this branch over without disturbing another branch's pins.
  forgetPins(logHome(repo))

proc settingDigests(repo: string): Table[string, string] =
  for (name, value) in trustSettings(repo):
    result[name] = sha256sumBytes(value)[0 ..< 32]

proc assertSettings(repo: string, mem: Memory) =
  ## Whoever can push can edit `.vault/config`. A line there can switch the
  ## signatures off, add a recipient or send the plaintext elsewhere, so a
  ## change is stopped until somebody on this machine says it is right.
  if mem.epoch.len == 0:
    return
  var moved: seq[string] = @[]
  for name, digest in settingDigests(repo):
    if mem.settings.getOrDefault(name) != digest:
      moved.add(name)
  if moved.len > 0:
    moved.sort()
    nvRaise("FATAL: .vault/config is not what this checkout last verified " &
            &"the vault log with: {moved.join(\", \")} changed.\n" &
            "  It decides who can read the vault, whose signature counts " &
            "and where files go.\n  If the change is right, `nimvault log " &
            "repin` accepts it.", 2)

proc branchMemory(repo: string, home: LogHome): Memory =
  ## A first visit has no local history. A different branch must still
  ## not silently authorize a new signer or a new recipient.
  result = readMemory(home.dir)
  if result.epoch.len > 0 or not logEnabled(repo):
    return
  var prior: Memory
  let settings = settingDigests(repo)
  for dir in histories(home.base):
    if dir == home.dir:
      continue
    let other = readMemory(dir)
    if other.epoch.len > 0:
      if other.settings == settings:
        return
      prior = other
  assertSettings(repo, prior)

# --- signing ---

proc keyIdFor(name, kind, signer: string): string =
  ## Four bytes that tell signature lines of one name apart. The signed-note
  ## recommendation is a hash over the name, a type byte and the public key;
  ## under type 0xff the type identifier follows the byte, and the signer is
  ## named as the vault config names it.
  sha256Raw(name, "\n", "\xff", kind, "\n", signer)[0 ..< 4]

proc assertSigner(cfg: GpgConfig) =
  let signer = cfg.effectiveSigner
  if signer notin ["gpg", "ssh", "none"]:
    nvRaise(&"FATAL: unknown signer: {cfg.signer}")
  if signer == "gpg" and cfg.usesAge:
    nvRaise("FATAL: " & AgeGpgSigner)

proc signCheckpoint(cfg: GpgConfig, text, origin: string): NoteSig =
  assertSigner(cfg)
  let signer = cfg.effectiveSigner
  if signer == "none":
    return NoteSig(name: origin, keyId: keyIdFor(origin, SigNone, ""),
                   sig: sha256Raw(text))
  let work = privateWorkDir()
  try:
    let path = work / "checkpoint"
    writePrivateFile(path, text)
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
                         origin, what: string): seq[string] =
  ## The config decides how a checkpoint must be signed; the note does not.
  ## A known key is a name and a key id together. A line under another name
  ## or id is skipped, as the signed-note rules ask for an unknown key. Every
  ## line from a known key must verify, and there must be one.
  assertSigner(cfg)
  let signer = cfg.effectiveSigner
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
      writePrivateFile(path, text)
      writePrivateFile(path & ".sig", s.sig)
      if signer == "ssh":
        sshVerify(cfg, path, text)
      else:
        let keys = gpgVerifiedSigners(cfg, path & ".sig", path, what)
        for fpr in keys:
          if s.keyId != keyIdFor(origin, SigGpg, fpr):
            nvRaise("FATAL: the signature line names a different signing key", 2)
          result.add(fpr)
    except NimvaultError as problem:
      nvRaise(failed & problem.msg.replace("FATAL: ", ""), 2)
    finally:
      discardPrivate(work)

# --- reading ---

proc segName(n: int): string =
  intToStr(n, 6)

proc hasLogFile(path, what: string): bool =
  ## Whether the log file is there. Something else at its place is refused.
  ## Through a symbolic link a reader would take some other file for the log,
  ## and a directory would stop the next append when the command has already
  ## changed the files it is about to log.
  if symlinkExists(path):
    nvRaise(&"FATAL: {what}: {path.extractFilename} is a symbolic link", 2)
  if dirExists(path):
    nvRaise(&"FATAL: {what}: {path.extractFilename} is a directory", 2)
  fileExists(path)

proc readLogFile(path, what: string, limit: int): string =
  ## A log file has a bounded size.
  if getFileSize(path) > limit:
    nvRaise(&"FATAL: {what}: {path.extractFilename} is too large to be part " &
            "of a log", 2)
  readVaultBytes(path)

proc readLeafFile(path, what: string): seq[string] =
  let data = readLogFile(path, what, MaxLeafFileBytes)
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
  if symlinkExists(segDir):
    nvRaise(&"FATAL: {what}: {SegDirName} is a symbolic link", 2)
  var n = 0
  while hasLogFile(segDir / segName(n), what):
    let part = readLeafFile(segDir / segName(n), what)
    if part.len != TileWidth:
      nvRaise(&"FATAL: {what}: segment {n} holds {part.len} leaves, not {TileWidth}", 2)
    result.add(part)
    inc n
  if dirExists(segDir):
    # A segment past a gap is a file nothing reads. Refuse it, whatever kind
    # of file it is: a later append would come to its number.
    var count = 0
    for kind, path in walkDir(segDir):
      if not path.endsWith(".tmp"):
        inc count
    if count != n:
      nvRaise(&"FATAL: {what}: the segments are not consecutive", 2)
  if hasLogFile(dir / TailName, what):
    let tail = readLeafFile(dir / TailName, what)
    if tail.len >= TileWidth:
      nvRaise(&"FATAL: {what}: the tail holds {tail.len} leaves", 2)
    result.add(tail)

proc prefixRoot(leaves: seq[string], n: int): string =
  ## The root over the first `n` leaves.
  var hashes: seq[string] = @[]
  for i in 0 ..< n:
    hashes.add(leafHash(leaves[i]))
  treeRoot(hashes)

proc loadWriter(repo: string, cfg: GpgConfig, writer: string,
                mem: Memory, recheck: bool): tuple[log: WriterLog, epoch: string] =
  let what = &"vault log {writer}"
  let cpPath = writerDir(repo, writer) / CheckpointName
  if not hasLogFile(cpPath, what):
    nvRaise(&"FATAL: {what} has no checkpoint; this checkout verified one.\n" &
            "  Get the file back with git. If the log is gone on purpose, " &
            "`nimvault log repin` accepts that.", 2)
  let raw = readLogFile(cpPath, what, MaxCheckpointBytes)
  let note = parseNote(raw)
  if not note.ok:
    nvRaise(&"FATAL: {what}: the checkpoint is not a signed note.\n  If a " &
            &"merge stopped there, take .vault/log/{writer}/ whole from one " &
            "side with git, then look at `nimvault log`.", 2)
  let parsed = parseCheckpoint(note.text)
  if not parsed.ok:
    nvRaise(&"FATAL: {what}: the checkpoint text does not parse", 2)
  let cp = parsed.cp
  let origin = parseOrigin(cp.origin)
  if not origin.ok or origin.writer != writer:
    nvRaise(&"FATAL: {what}: the checkpoint is for {shown(cp.origin)}", 2)
  if mem.epoch.len > 0 and origin.epoch != mem.epoch:
    nvRaise(&"FATAL: {what} is not from the vault log this checkout " &
            "verified: the log was started again, or the files come from " &
            "somewhere else.\n  After a `nimvault log init --reset` you know " &
            "of, or when another vault was at this path before, `nimvault " &
            "log repin` accepts the new log.", 2)
  let all = diskLeaves(repo, writer)
  if cp.size > all.len:
    nvRaise(&"FATAL: {what} is cut short: the checkpoint signs {cp.size} " &
            &"leaves and {all.len} are on disk", 2)
  let root = prefixRoot(all, cp.size)
  if root != cp.root:
    nvRaise(&"FATAL: {what}: the leaves do not hash to the signed root", 2)
  let pinned = writer in mem.pins
  let pin = mem.pins.getOrDefault(writer)
  if pinned:
    if cp.size < pin.size:
      nvRaise(&"FATAL: {what} went back from {pin.size} leaves to {cp.size}.\n" &
              "  This checkout has verified the longer log. If the history " &
              "was rewritten on purpose, `nimvault log repin` accepts it.", 2)
    if prefixRoot(all, pin.size) != pin.root:
      nvRaise(&"FATAL: {what} no longer starts with the {pin.size} leaves " &
              "this checkout verified.\n  If the history was rewritten on " &
              "purpose, `nimvault log repin` accepts it.", 2)
  # The root commits to every leaf, and `assertSettings` holds the signers to
  # the ones the pin was made under, so a checkpoint equal to the pinned one
  # is a text whose signature this checkout has checked.
  result.log = WriterLog(writer: writer, leaves: all[0 ..< cp.size],
                         trailing: all.len - cp.size, root: root)
  if recheck or not (pinned and pin.size == cp.size and pin.root == cp.root):
    let keys = verifyCheckpointSig(cfg, note.text, note.sigs, cp.origin, what)
    if recheck:
      result.log.note = raw
      result.log.signers = keys
  result.epoch = origin.epoch

proc writerIds(repo: string): seq[string] =
  for kind, path in walkDir(logDir(repo)):
    if kind == pcDir and isWriterId(path.extractFilename):
      result.add(path.extractFilename)
  result.sort()

proc loadLogs(repo: string, cfg: GpgConfig, mem: Memory,
              recheck = false): VaultLog =
  ## Read and verify every writer's log against `mem`. Raises with exit code
  ## 2, and writes nothing.
  if not logEnabled(repo):
    if mem.pins.len > 0:
      nvRaise("FATAL: this vault had a signed log on this checkout and has " &
              "none now.\n  If it was removed on purpose, or another vault " &
              "was at this path before, `nimvault log repin` accepts that.", 2)
    return
  if symlinkExists(logDir(repo)):
    nvRaise("FATAL: .vault/log is a symbolic link", 2)
  assertSettings(repo, mem)
  result.enabled = true
  result.epoch = mem.epoch
  type Latest = tuple[clock: int, writer: string, index: int, put: bool, hash: string]
  var latest = initTable[string, Latest]()
  var clocks = initHashSet[int]()
  let ids = writerIds(repo)
  for w in ids:
    let cp = writerDir(repo, w) / CheckpointName
    if w notin mem.pins and not fileExists(cp) and not symlinkExists(cp):
      # A first append that stopped before it signed. It says no more than a
      # directory that is not there, and the writer's next append replaces it.
      continue
    let got = loadWriter(repo, cfg, w, mem, recheck)
    if result.epoch.len == 0:
      result.epoch = got.epoch
    elif got.epoch != result.epoch:
      nvRaise(&"FATAL: vault log {w} belongs to another epoch than the logs " &
              "beside it.\n  One vault has one: remove the directory that " &
              "does not belong here, or run `nimvault log init --reset`.", 2)
    for i, line in got.log.leaves:
      let p = parseLeaf(line)
      if not p.ok:
        # Passed over, it could be the leaf that says a file is gone.
        nvRaise(&"FATAL: vault log {w}: this version cannot read leaf {i}.\n" &
                "  A newer nimvault may have written it.", 2)
      clocks.incl(p.leaf.clock)
      result.clock = max(result.clock, p.leaf.clock)
      let cand: Latest = (p.leaf.clock, w, i, p.leaf.put, p.leaf.hash)
      if p.leaf.path notin latest:
        latest[p.leaf.path] = cand
      else:
        let cur = latest[p.leaf.path]
        if (cur.clock, cur.writer, cur.index) < (cand.clock, cand.writer, cand.index):
          latest[p.leaf.path] = cand
    result.writers.add(got.log)
  for w, pin in mem.pins:
    if w notin ids:
      nvRaise(&"FATAL: vault log {w} is gone; this checkout verified it at " &
              &"{pin.size} leaves.\n  If it was removed on purpose, " &
              "`nimvault log repin` accepts that.", 2)
  for path, l in latest:
    if l.put:
      result.state[path] = l.hash
    else:
      result.removed.incl(path)
  var next = 1
  while next in clocks:
    inc next
  if next <= result.clock:
    result.gap = next

proc memoryOf(repo: string, log: VaultLog): Memory =
  result.epoch = log.epoch
  result.settings = settingDigests(repo)
  for w in log.writers:
    result.pins[w.writer] = (w.leaves.len, w.root)

proc loadVaultLog*(repo: string, cfg: GpgConfig): VaultLog =
  ## Read and verify every writer's log, and remember what was verified.
  ## Raises with exit code 2 when a log does not verify, got shorter, changed
  ## an old leaf, or is gone, and when the config is not the one the logs
  ## verified under.
  let home = logHome(repo)
  let mem = branchMemory(repo, home)
  result = loadLogs(repo, cfg, mem)
  result.home = home
  if result.writers.len > 0:
    home.requireCurrent(repo)
    home.bindVerified()
    let now = memoryOf(repo, result)
    if now != mem:
      home.writeMemory(now)

proc covered*(rel: string): bool =
  ## Whether the log speaks for `rel`: the names a command reads. Those are
  ## the manifest, the key files and the payloads at the top of `.vault/`,
  ## the records in `e/` and the fragments in `a/`, and their signatures. An
  ## editor's backup or a file of the desktop is nobody's business here.
  let name = if rel.endsWith(".sig"): rel[0 ..< rel.len - 4] else: rel
  let (dir, stem, ext) = splitFile(name)
  if ext != ".gpg" and ext != ".age":
    return false
  if dir.len > 0:
    return dir == EntryDirName or dir == AppendDirName
  isId(stem) or stem == "manifest" or stem == "keys" or stem.startsWith("keys.")

proc isPayload*(rel: string): bool =
  ## `<id>.gpg` or `<id>.age` at the top of `.vault/`.
  let (dir, stem, ext) = splitFile(rel)
  dir.len == 0 and isId(stem) and (ext == ".gpg" or ext == ".age")

proc fileState(path: string): string =
  ## The SHA-256 of a regular file, `LinkMark` for anything else that sits
  ## there, "" for nothing. Links and pipes must not pass as absent.
  if symlinkExists(path): LinkMark
  elif fileExists(path): vaultDigest(path)
  elif dirExists(path): ""
  else:
    try:
      discard getFileInfo(path)
      LinkMark
    except OSError:
      ""

proc refuseNonFile(repo, rel: string) =
  let link = symlinkExists(repo / ".vault" / rel)
  let reason = if link: "is a symbolic link" else: "is not a regular file"
  nvRaise(&"FATAL: .vault/{shown(rel)} {reason}. The log signs regular " &
          "files only: remove it or put the file back.")

proc diskState*(repo: string, payloads = true): Table[string, string] =
  ## Every file under `.vault/` the log speaks for, by relative path, with
  ## its `fileState`. The plaintext `config` and `blob-index`, the log itself
  ## and what a write in progress owns (`.tmp`, `.pending`) are not among
  ## them. A partial scan skips regular payloads but keeps link markers.
  let dir = repo / ".vault"
  for sub in ["", EntryDirName, AppendDirName]:
    let here = if sub.len > 0: dir / sub else: dir
    if sub.len > 0 and symlinkExists(here):
      result[sub] = LinkMark
      continue
    if not dirExists(here):
      continue
    for kind, path in walkDir(here):
      let name = path.extractFilename
      let rel = if sub.len > 0: sub & "/" & name else: name
      if kind == pcDir or not covered(rel):
        continue
      if not payloads and isPayload(rel) and kind == pcFile and fileExists(path):
        continue
      result[rel] = fileState(path)

proc fragmentPart(rel: string, disk: Table[string, string]): bool =
  ## An unsigned fragment of a writer with no secret key, or the payload of an
  ## entry that still is such a fragment.
  if rel.startsWith(AppendDirName & "/"):
    return true
  let id = rel.splitFile.name
  isPayload(rel) and
    ((AppendDirName & "/" & id & ".gpg") in disk or
     (AppendDirName & "/" & id & ".age") in disk)

proc logDrift*(log: VaultLog, disk: Table[string, string],
               payloads = true): LogDrift =
  ## Where the files and the log disagree. `changed`, `missing` and
  ## `revived` contradict a signed leaf: an old version put back, a file
  ## dropped, a removed entry restored. `stray` and `unlogged` are files no
  ## leaf names. A signed writer logs every file it writes, so such a file
  ## is one nobody vouched for. Only the files of a writer that cannot sign
  ## are let through as `unlogged`, and a keyed load does not trust those
  ## without being told to adopt them.
  ##
  ## A partial scan still reports non-regular files in place of payloads.
  for path, hash in log.state:
    if not payloads and isPayload(path) and disk.getOrDefault(path) != LinkMark:
      continue
    if path notin disk:
      result.missing.add(path)
    elif disk[path] != hash:
      result.changed.add(path)
  for path, hash in disk:
    if path in log.removed:
      result.revived.add(path)
    elif path notin log.state:
      if hash != LinkMark and fragmentPart(path, disk):
        result.unlogged.add(path)
      else:
        result.stray.add(path)
  result.changed.sort()
  result.missing.sort()
  result.revived.sort()
  result.stray.sort()
  result.unlogged.sort()

proc contradicts*(d: LogDrift): int =
  ## How many files the log does not vouch for as they are.
  d.changed.len + d.missing.len + d.revived.len + d.stray.len

proc driftLines*(d: LogDrift): seq[string] =
  for p in d.changed:
    result.add(&"changed {shown(p)}")
  for p in d.missing:
    result.add(&"missing {shown(p)}")
  for p in d.revived:
    result.add(&"removed and back {shown(p)}")
  for p in d.stray:
    result.add(&"not in the log {shown(p)}")

proc assertNoDrift(repo: string, log: VaultLog) =
  ## Stop when a file a command is about to trust is not what the log says.
  ##
  ## The record authenticates a payload when a command opens it. An unrelated
  ## missing or stale payload must not keep a reader from the other entries.
  var d = logDrift(log, diskState(repo, payloads = false), payloads = false)
  if d.contradicts == 0:
    return
  # A rollback can replace the record and its payload together. On refusal,
  # name both without reading the other payloads or losing the first error.
  var changedBlobs: seq[string]
  for record in d.changed:
    if record.parentDir != EntryDirName:
      continue
    let blob = record.extractFilename
    if not isPayload(blob) or blob notin log.state or blob in d.changed:
      continue
    try:
      let actual = fileState(repo / ".vault" / blob)
      if actual.len > 0 and actual != log.state[blob]:
        changedBlobs.add(blob)
    except IOError, OSError, NimvaultError:
      # The changed record still blocks the command if its blob is unreadable.
      continue
  if changedBlobs.len > 0:
    d.changed.add(changedBlobs)
    d.changed.sort()
  var msg = &"FATAL: {d.contradicts} file(s) under .vault do not match the " &
            "signed vault log:\n"
  for line in driftLines(d):
    msg.add("  " & line & "\n")
  if d.missing.len > 0:
    msg.add("  A missing file may not be committed yet on the machine that " &
            "wrote it. Get it from there:\n  `nimvault log accept` would " &
            "sign it as removed.\n")
  msg.add("  `nimvault log accept` signs the files as they are. That is " &
          "right after a merge you resolved\n  by hand, and after a command " &
          "that was stopped before it could sign what it wrote.")
  nvRaise(msg, 2)

# --- writing ---

proc keepBytes*(repo: string) =
  ## Tell git to leave the files under `.vault/` as they are. A checkout that
  ## converts line ends changes the log and its checkpoints, and then no
  ## signature verifies there.
  let path = repo / ".vault" / ".gitattributes"
  if not fileExists(path) and not symlinkExists(path):
    writeAtomic(path, "# Encrypted and signed files: git must not convert " &
                      "line ends in them.\n* -text\n")

proc makeDir(dir: string) =
  ## `createDir`, with the new name on stable storage.
  if not dirExists(dir):
    createDir(dir)
    syncParentDir(dir)

proc writeLogFile(path, content: string) =
  ## `writeAtomic`, past a directory that a commit planted at the temporary
  ## name. It would stop the write when the command has already changed the
  ## files it is about to log, and the name is this program's own.
  let tmp = path & ".tmp"
  if dirExists(tmp) and not symlinkExists(tmp):
    removeDir(tmp)
  writeAtomic(path, content)

proc writeWriter(repo: string, home: LogHome, cfg: GpgConfig,
                 epoch, writer: string,
                 leaves: seq[string]): string =
  ## Sign a checkpoint over `leaves` and put the log on disk. The signature
  ## comes first and has to verify: a signer that fails, or one that no reader
  ## accepts, leaves the log as it was. The leaves go down before the
  ## checkpoint that counts them, so a crash in between leaves a log with
  ## unsigned leaves at its end, which a reader skips and the next append
  ## replaces. Returns the root.
  let dir = writerDir(repo, writer)
  let segDir = dir / SegDirName
  let cp = Checkpoint(origin: originFor(epoch, writer), size: leaves.len,
                      root: prefixRoot(leaves, leaves.len))
  let text = checkpointText(cp)
  let sig = signCheckpoint(cfg, text, cp.origin)
  discard verifyCheckpointSig(cfg, text, @[sig], cp.origin, "the new checkpoint")
  let note = noteText(text, [sig])
  home.requireCurrent(repo)
  makeDir(logDir(repo))
  makeDir(dir)
  let full = leaves.len div TileWidth
  if full > 0:
    makeDir(segDir)
  var kept = initHashSet[string]()
  for i in 0 ..< full:
    let path = segDir / segName(i)
    kept.incl(segName(i))
    let content = leaves[i * TileWidth ..< (i + 1) * TileWidth].join("\n") & "\n"
    if symlinkExists(path) or not fileExists(path) or readVaultBytes(path) != content:
      writeLogFile(path, content)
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
  writeLogFile(dir / TailName, if tail.len > 0: tail.join("\n") & "\n" else: "")
  writeLogFile(dir / CheckpointName, note)
  cp.root

proc readyToSign(repo: string, cfg: GpgConfig, log: VaultLog): string =
  ## Raise when an append could not be written or signed, whatever is in it.
  ## A prompt that is refused later is the one thing this cannot foresee.
  log.home.requireCurrent(repo)
  log.home.bindVerified(mustWrite = true)
  let writer = writerAt(log.home, true)
  if log.clock >= MaxClock:
    nvRaise("FATAL: the vault log clock is at its limit; `nimvault log init " &
            "--reset` starts the log again")
  let dir = writerDir(repo, writer)
  for d in [logDir(repo), dir, dir / SegDirName]:
    if symlinkExists(d):
      nvRaise(&"FATAL: {d} is a symbolic link; a vault log is written to " &
              "real directories only")
  assertSigner(cfg)
  if cfg.effectiveSigner != "none" and explicitPublicOnly(cfg):
    nvRaise("FATAL: signing the vault log takes a secret key, and this " &
            "command was told to use none.", 3)
  case cfg.effectiveSigner
  of "ssh": discard sshSigningKey(cfg)
  of "gpg": discard signingKey(cfg)
  else: discard
  result = writer

proc appendLeaves(repo: string, cfg: GpgConfig, log: var VaultLog,
                  changes: seq[LogChange], evenIfEmpty = false) =
  ## Append one leaf per change to this checkout's log, sign it and remember
  ## it.
  if changes.len == 0 and not evenIfEmpty:
    return
  let writer = readyToSign(repo, cfg, log)
  if log.epoch.len == 0:
    log.epoch = genId()
  var slot = -1
  for i, w in log.writers:
    if w.writer == writer:
      slot = i
  if slot < 0:
    log.writers.add(WriterLog(writer: writer))
    slot = log.writers.high
  var mine = log.writers[slot].leaves
  let clock = log.clock + 1
  let stamp = getTime().toUnix()
  var sorted = changes
  sorted.sort(proc (a, b: LogChange): int = cmp(a.path, b.path))
  for c in sorted:
    mine.add(leafLine(LogLeaf(clock: clock, time: stamp, put: c.hash.len > 0,
                              hash: c.hash, path: c.path)))
  let root = writeWriter(repo, log.home, cfg, log.epoch, writer, mine)
  log.writers[slot] = WriterLog(writer: writer, leaves: mine, root: root)
  if sorted.len > 0:
    log.clock = clock
  for c in sorted:
    if c.hash.len > 0:
      log.state[c.path] = c.hash
      log.removed.excl(c.path)
    else:
      log.state.del(c.path)
      log.removed.incl(c.path)
  log.home.requireCurrent(repo)
  log.home.writeMemory(memoryOf(repo, log))

proc beginLog*(repo: string, cfg: GpgConfig): VaultLog =
  ## Verify the log and stop the command when a file it is about to trust is
  ## not what the log says. A command that only reads needs nothing more: it
  ## changes no file under `.vault/` that the log speaks for, and signs
  ## nothing.
  forgetWritten()
  let outer = getCurrentException()
  if logEnabled(repo) and publicKeyOnly(cfg):
    # A writer with no secret key reads nothing the log vouches for: it
    # encrypts new files to public keys and leaves the rest alone. What it
    # would need to verify a checkpoint may not be on the machine either.
    # The config decides whom it encrypts to, so that is compared.
    result.home = logHome(repo)
    assertSettings(repo, branchMemory(repo, result.home))
    result.enabled = true
    result.outer = outer
    return
  result = loadVaultLog(repo, cfg)
  result.outer = outer
  if not result.enabled:
    return
  if result.gap > 0:
    stderr.writeLine(&"warning: no vault log has an entry for write " &
                     &"{result.gap}; the log of one writer is missing here")
  assertNoDrift(repo, result)

proc readyToWrite*(repo: string, cfg: GpgConfig, log: VaultLog) =
  ## Called by a command before the first change it makes. It finds out while
  ## nothing has happened yet that what follows cannot be signed: without
  ## that, the files change, the log does not, and every later command stops.
  ##
  ## The files are compared once more. The command has read them since, and
  ## may have waited at a prompt while a `git pull` replaced some.
  if not log.enabled:
    return
  if publicKeyOnly(cfg):
    log.home.requireCurrent(repo)
    return
  discard readyToSign(repo, cfg, log)
  assertNoDrift(repo, log)

proc finishLog*(repo: string, cfg: GpgConfig, log: var VaultLog) =
  ## Append a leaf for each file this command wrote or removed, so that the
  ## log says what is on disk. A file that anything else changed is not the
  ## command's to vouch for, and the next command compares it like any other.
  if not log.enabled:
    return
  let dir = normalizedPath(repo / ".vault")
  var list: seq[LogChange] = @[]
  for path in writtenFiles():
    let rel = relativePath(path, dir, '/')
    if not covered(rel):
      continue
    let hash = fileState(path)
    if hash != LinkMark and hash != log.state.getOrDefault(rel):
      list.add((rel, hash))
  if list.len == 0:
    return
  if publicKeyOnly(cfg):
    # No secret key, no signature. The files stay unlogged, and a keyed
    # machine sees them as such.
    if not nvQuiet:
      stderr.writeLine(&"note: {list.len} new file(s) are not in the vault " &
                       "log; `nimvault rotate --adopt` on a machine with the " &
                       "signing key adds them")
    return
  appendLeaves(repo, cfg, log, list)

proc closeLog*(repo: string, cfg: GpgConfig, log: var VaultLog) =
  ## `finishLog` for the end of a command that writes, run from a `defer`. A
  ## command that is failing still gets its writes logged: left out, a file
  ## it rewrote would contradict the log and stop every later command. Its own
  ## error is the one to report, so a failure to sign is then only a warning.
  ## An exception that was already being handled when the command began is not
  ## the command failing.
  const unsigned = "\n  What the command wrote is in place and not in the " &
    "log. `nimvault log accept` signs it."
  let failing = getCurrentException() != log.outer
  try:
    finishLog(repo, cfg, log)
  except NimvaultError as problem:
    if not failing:
      nvRaise(problem.msg & unsigned, problem.code)
    stderr.writeLine("warning: the vault log was not updated: " & problem.msg &
                     unsigned)

proc initLog*(repo: string, cfg: GpgConfig, reset = false): int =
  ## Start a log that holds every file on disk, in a new epoch. `reset`
  ## replaces the logs that are there: the way out when a writer's signing key
  ## has left the config and its log can no longer verify. Returns the leaves
  ## written.
  ##
  ## The checkpoint is signed before anything is written or removed, so a
  ## signer that fails leaves the vault as it was.
  if logEnabled(repo) and not reset:
    nvRaise("FATAL: this vault already has a log.\n  `nimvault log accept` " &
            "signs files the log does not match; `nimvault log init --reset` " &
            "starts the log again from what is on disk.")
  let home = logHome(repo)
  if not reset:
    # Raises when this checkout has verified a log here. A new one over files
    # somebody stripped of the old would sign whatever they put there.
    discard loadVaultLog(repo, cfg)
  else:
    # The files are signed as they are. What the old log has to say about
    # them is worth reading first.
    try:
      let old = loadLogs(repo, cfg, readMemory(home.dir))
      if old.enabled:
        for line in driftLines(logDrift(old, diskState(repo))):
          stderr.writeLine("warning: not what the old log says, and signed " &
                           "as it is: " & line)
    except NimvaultError as problem:
      stderr.writeLine("warning: the files could not be compared with the " &
                       "old log: " & problem.msg.replace("FATAL: ", ""))
  ensureVaultDir(repo)
  var list: seq[LogChange] = @[]
  for path, hash in diskState(repo):
    if hash == LinkMark:
      refuseNonFile(repo, path)
    list.add((path, hash))
  # Leaves of the old epoch cannot come back, so the clock starts at 1.
  var log = VaultLog(enabled: true, epoch: genId(), home: home)
  appendLeaves(repo, cfg, log, list, evenIfEmpty = true)
  if reset:
    let mine = writerAt(home, false)
    for w in writerIds(repo):
      if w != mine:
        removeDir(writerDir(repo, w))
  # The log says what the blob-index said, signed, so the index goes once
  # the log stands.
  let index = repo / ".vault" / "blob-index"
  if fileExists(index) or symlinkExists(index):
    removeFile(index)
  keepBytes(repo)
  list.len

proc acceptChanges*(repo: string, cfg: GpgConfig,
                    only: seq[string] = @[]): seq[LogChange] =
  ## Sign the files as they are: every path where disk and log disagree, or
  ## the ones named in `only` (relative to `.vault/`). Returns what was
  ## signed, by path.
  var log = loadVaultLog(repo, cfg)
  if not log.enabled:
    nvRaise("FATAL: this vault has no log; `nimvault log init` starts one")
  # A command killed between the two renames of a signed file left the new
  # signature beside the old file. Signed like that, the pair would never
  # verify again.
  for sub in ["", EntryDirName]:
    let here = if sub.len > 0: repo / ".vault" / sub else: repo / ".vault"
    if symlinkExists(here):
      continue
    var halves: seq[string] = @[]
    for kind, path in walkDir(here):
      if kind == pcFile and path.endsWith(".tmp"):
        halves.add(path[0 ..< path.len - ".tmp".len])
    for dest in halves:
      discard finishPublish(cfg, dest)
  let disk = diskState(repo)
  let d = logDrift(log, disk)
  let present = d.changed & d.revived & d.stray & d.unlogged
  for p in only:
    if p notin present and p notin d.missing:
      nvRaise(&"FATAL: {shown(p)} does not differ from the vault log.\n  " &
              "Name files relative to .vault/, as `nimvault log` lists them.")
  for p in present:
    if only.len > 0 and p notin only:
      continue
    if disk[p] == LinkMark:
      refuseNonFile(repo, p)
    if not loggable(p):
      # An unnamed path that cannot fit in a leaf stays visible as drift.
      if only.len == 0:
        continue
      nvRaise(&"FATAL: {shown(p)} cannot be logged: a leaf is one line, and " &
              "this name holds a control character or is over 4096 bytes.")
    result.add((p, disk[p]))
  for p in d.missing:
    if only.len == 0 or p in only:
      result.add((p, ""))
  result.sort(proc (a, b: LogChange): int = cmp(a.path, b.path))
  appendLeaves(repo, cfg, log, result)

type Endorsement = tuple[note: string, signers: seq[string], baseline: Memory]

proc endorsementSource(repo: string, cfg: GpgConfig, writer: string,
                       mem: Memory): Endorsement =
  ## An unchanged size and root say nothing about today's signature lines.
  ## Verify them even for pinned logs. Leave the pins alone on a refusal.
  let log = loadLogs(repo, cfg, mem, recheck = true)
  if log.gap != 0:
    nvRaise(&"FATAL: cannot endorse a history missing write {log.gap}", 2)
  for w in log.writers:
    if w.trailing != 0:
      nvRaise(&"FATAL: vault log {w.writer} has unsigned trailing leaves", 2)
    if w.writer == writer:
      result.note = w.note
      result.signers = w.signers
  if result.note.len == 0:
    nvRaise(&"FATAL: no checkpoint for vault log {writer}", 2)
  let drift = logDrift(log, diskState(repo))
  if drift.contradicts != 0 or drift.unlogged.len != 0:
    nvRaise("FATAL: files differ from the vault log. Check them with " &
            "`nimvault log` before endorsing a checkpoint.", 2)
  result.baseline = memoryOf(repo, log)

proc endorsedNote(cfg: GpgConfig, source: Endorsement, writer: string): string =
  let note = parseNote(source.note)
  let origin = originFor(source.baseline.epoch, writer)
  var lines: seq[NoteSig]
  if cfg.effectiveSigner == "gpg":
    let key = signingKey(cfg)
    if key in source.signers:
      return source.note
    if note.sigs.len >= MaxNoteSigs or source.signers.len >= MaxOwnSigs:
      nvRaise("FATAL: no room for another signature on this checkpoint", 2)
    lines = note.sigs
  else:
    # SSH identifies the principal, not an individual key. Keeping the
    # old line for this principal would still require the retired key.
    let id = keyIdFor(origin, SigSsh, cfg.signerIdentity)
    for line in note.sigs:
      if line.name != origin or line.keyId != id:
        lines.add(line)
  lines.add(signCheckpoint(cfg, note.text, origin))
  result = noteText(note.text, lines)
  if result.len > MaxCheckpointBytes or not parseNote(result).ok:
    nvRaise("FATAL: the endorsed checkpoint does not fit in a signed note", 2)
  discard verifyCheckpointSig(cfg, note.text, lines, origin, "the endorsed checkpoint")

proc endorseCheckpoint*(repo: string, cfg: GpgConfig, writer: string): bool =
  ## Endorse one verified checkpoint while the retiring key still counts.
  ## The caller holds the vault lock. No writer ID or leaf is created.
  if not isWriterId(writer):
    nvRaise("usage: nimvault log endorse --writer ID")
  assertSigner(cfg)
  if cfg.effectiveSigner == "none":
    nvRaise("FATAL: a digest cannot endorse a checkpoint")
  if explicitPublicOnly(cfg):
    nvRaise("FATAL: endorsing a checkpoint requires a signing key", 3)
  let home = logHome(repo)
  let mem = branchMemory(repo, home)
  let source = endorsementSource(repo, cfg, writer, mem)
  home.requireCurrent(repo)
  let updated = endorsedNote(cfg, source, writer)
  result = updated != source.note
  if result:
    # Git and other programs need not take the lock. A prompt may have
    # kept us waiting while the files or the signatures changed.
    home.requireCurrent(repo)
    if endorsementSource(repo, cfg, writer, source.baseline) != source:
      nvRaise("FATAL: the vault changed while endorsing the checkpoint", 2)
    home.requireCurrent(repo)
    writeAtomic(writerDir(repo, writer) / CheckpointName, updated)
  home.requireCurrent(repo)
  home.bindVerified()
  if source.baseline != mem:
    home.writeMemory(source.baseline)

proc repinLog*(repo: string, cfg: GpgConfig) =
  ## Take the logs and the config as they are now for the starting point. The
  ## logs have to verify first: what this checkout remembers is dropped only
  ## for something to put in its place.
  ##
  ## When this checkout's own log is not what it wrote, because a branch or a
  ## copy of the home has another history of it, the checkout becomes a new
  ## writer. Appending to the old id would give one log two histories.
  let home = logHome(repo)
  let old = readMemory(home.dir)
  let log = loadLogs(repo, cfg, Memory())
  home.requireCurrent(repo)
  home.bindVerified(mustWrite = true)
  let mine = writerAt(home, false)
  if mine in old.pins and log.epoch == old.epoch:
    let pin = old.pins[mine]
    var same = false
    for w in log.writers:
      if w.writer == mine:
        same = w.leaves.len >= pin.size and prefixRoot(w.leaves, pin.size) == pin.root
    if not same:
      removeFile(home.dir / "writer")
  if log.writers.len > 0:
    home.writeMemory(memoryOf(repo, log))
  else:
    forgetPins(home)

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
      writeUserFile(root / path, data)
    createDir(root)
    writeUserFile(root / CheckpointName,
                  readFile(writerDir(repo, w.writer) / CheckpointName))
    result.add(root)
  if writer.len > 0 and result.len == 0:
    nvRaise(&"FATAL: no vault log is named {shown(writer)}")
