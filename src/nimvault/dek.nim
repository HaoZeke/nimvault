## Per-file data keys, and the payload encryption that uses them (format v6).
##
## Until v6 each blob was encrypted straight to the recipient. Both backends do
## envelope encryption internally -- GPG draws a session key per file, age a
## file key -- but that wrapping lives *inside* the blob, so the recipient is
## baked into every payload and changing or adding one rewrites the whole vault.
## For a vault of a few hundred entries that is a full re-encrypt to let a
## second machine read, and a diff nobody can review.
##
## v6 hoists the key out of the payload. Each blob is encrypted under its own
## random data key, and the data key travels in the entry's record, which is
## encrypted to the recipients. Adding a machine or rotating a recipient key
## then rewrites records of a few hundred bytes and leaves every payload
## alone. Before there were records, and still in a vault that has none, the
## data keys live together in one small file per recipient group.
##
## What that gives, precisely: rotation of the *wrapping*. A data key that has
## already leaked stays useful to whoever holds it, because the old ciphertext
## is unchanged -- recovering from that needs the payload re-encrypted, which is
## what `rotate --rekey` is for. The distinction between cheap rewrapping and
## real re-encryption is the subject of Everspaugh et al., CRYPTO 2017
## (doi:10.1007/978-3-319-63697-9_4); updatable encryption exists to narrow the
## gap (Lehmann and Tackmann, EUROCRYPT 2018,
## doi:10.1007/978-3-319-78372-7_22). Conflating the two is how a tool claims a
## compromise was handled when it was not.
##
## Per backend the "data key" is whatever opens a payload non-interactively:
##
## | Backend | Data key | Payload |
## | ------- | -------- | ------- |
## | gpg | 256-bit passphrase, hex | `gpg --symmetric` |
## | age | x25519 identity | `age -r <recipient>` |
##
## Both are ordinary documented modes of the backend already in use, so v6 adds
## no new dependency and no hand-rolled primitive.

import std/[os, osproc, streams, strutils, strformat, sysrand, tables,
            algorithm, sets, sequtils, posix]
import ./gpg
from ./age import ageKeygenBinary, ageRecipientForIdentity, ageBinary
import ./crypto
import ./fsat

const
  KeysFileStem* = "keys"
  DekBytes = 32

type DekTable* = Table[string, string]   ## entry id -> data key

# --- recipient groups -------------------------------------------------------
#
# One key file per distinct recipient set rather than one for the whole vault,
# so a machine holding only some of the keys decrypts only the entries meant
# for it. Without this, splitting paths between machines would be decoration:
# every machine that can read the single key file can read every payload.
#
# The group is named by a digest of its recipient set, not by a label, so two
# rules naming the same recipients share one file and renaming a rule does not
# orphan a key file.

proc normalizedRecipients*(recips: seq[string]): seq[string] =
  ## Sorted and deduplicated, so the name of a group depends on the set and not
  ## on how it was written.
  var seen = initHashSet[string]()
  for r in recips:
    let s = r.strip()
    if s.len > 0 and s notin seen:
      seen.incl(s)
      result.add(s)
  result.sort()

proc groupId*(recips: seq[string]): string =
  let norm = normalizedRecipients(recips)
  if norm.len == 0:
    return "default"
  sha256sumBytes(norm.join("\n"))[0 ..< 16]

proc matchesGlob(pattern, path: string): bool =
  ## `**` spans separators, `*` does not, and a pattern ending in `/` matches
  ## everything beneath it. `?` and the other punctuation are literal, and the
  ## match is anchored at both ends. Deliberately small: a rule that is hard
  ## to predict is a rule that silently sends a secret to the wrong machine.
  ##
  ## Same paths as the old glob-to-PCRE translation (`**/` was `(.*/)?`, a
  ## bare `**` was `.*`, a single `*` was `[^/]*`), without loading libpcre.
  var pat = pattern.strip()
  if pat.len == 0:
    return false
  if pat.endsWith("/"):
    pat.add("**")

  proc rec(pi, ti: int): bool =
    if pi == pat.len:
      # `$` is the end, or the position just before one trailing newline.
      if ti == path.len:
        return true
      return ti == path.len - 1 and path[ti] == '\n'
    if pi + 1 < pat.len and pat[pi] == '*' and pat[pi + 1] == '*':
      if pi + 2 < pat.len and pat[pi + 2] == '/':
        # Optional run of segments on this line: `dir/name` and a bare `name`.
        # `.` does not cross a newline, so a `/` past one does not count.
        let rest = pi + 3
        var limit = ti
        while limit < path.len and path[limit] != '\n':
          inc limit
        var k = limit - 1
        while k >= ti:
          if path[k] == '/':
            if rec(rest, k + 1):
              return true
          dec k
        return rec(rest, ti)
      # `.*` stays on this line.
      let rest = pi + 2
      var limit = ti
      while limit < path.len and path[limit] != '\n':
        inc limit
      for n in countdown(limit, ti):
        if rec(rest, n):
          return true
      return false
    elif pat[pi] == '*':
      let rest = pi + 1
      var endPos = ti
      while endPos < path.len and path[endPos] != '/':
        inc endPos
      for n in countdown(endPos, ti):
        if rec(rest, n):
          return true
      return false
    elif ti < path.len and path[ti] == pat[pi]:
      rec(pi + 1, ti + 1)
    else:
      false

  rec(0, 0)

when defined(nimvaultTest):
  proc matchGlob*(pattern, path: string): bool =
    ## Test hook for the wrap-rule glob.
    matchesGlob(pattern, path)

proc wrapMatch*(cfg: GpgConfig, path: string): tuple[recipients: seq[string],
                                                     rule: string] =
  ## First matching `wrap` rule wins. `rule` is the glob, empty when the
  ## configured recipient is the fallback. A match that names nobody is an
  ## error: falling through would seal the entry to the owner, which is a
  ## different set from the one the rule wrote down.
  for rule in cfg.wraps:
    let idx = rule.rfind(':')
    if idx <= 0:
      continue
    let pat = rule[0 ..< idx].strip()
    let recips = rule[idx + 1 .. ^1].split(',')
    var hit = matchesGlob(pat, path)
    # Documented `~/…` rules must still match a `root = repo` stored path.
    if not hit and cfg.root.len > 0 and pat.startsWith("~/"):
      hit = matchesGlob(pat[2 .. ^1], path)
    if not hit and cfg.root.len == 0 and path.startsWith("~/") and
       not pat.startsWith("~/"):
      hit = matchesGlob(pat, path[2 .. ^1])
    if hit:
      let norm = normalizedRecipients(recips)
      if norm.len == 0:
        nvRaise(&"FATAL: wrap rule '{pat}' matches {path} but names no recipient")
      return (norm, pat)
  (normalizedRecipients(@[cfg.recipient]), "")

proc recipientsFor*(cfg: GpgConfig, path: string): seq[string] =
  ## Recipients for one entry. Order in the file is the precedence, so the
  ## specific rules go above the general one.
  wrapMatch(cfg, path).recipients

proc groupKeysPath*(repo: string, cfg: GpgConfig, gid: string): string =
  repo / ".vault" / (KeysFileStem & "." & gid & cfg.blobExt)

proc keyFiles*(repo: string, cfg: GpgConfig): seq[string] =
  ## Every data-key file present, grouped or legacy flat, either backend.
  let dir = repo / ".vault"
  if not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if name.startsWith(KeysFileStem & ".") and
       (name.endsWith(".gpg") or name.endsWith(".age")):
      result.add(path)


proc keysPath*(repo: string, cfg: GpgConfig): string =
  repo / ".vault" / (KeysFileStem & cfg.blobExt)

proc newDek*(cfg: GpgConfig): string =
  ## Fresh data key for one entry.
  if cfg.usesAge:
    # An age identity is the only thing age will decrypt with unattended, so
    # that is what a data key is for this backend.
    let p = nvSpawn(ageKeygenBinary(), [], {poUsePath})
    var none = ""
    let got = exchangeProcess(p, none, -1)
    if got.code != 0:
      var noise = got.output & got.err
      burnString(noise)
      nvRaise(&"FATAL: age-keygen failed (exit {got.code})")
    var output = got.output
    for line in output.splitLines:
      let s = line.strip()
      if s.startsWith("AGE-SECRET-KEY-"):
        result.add(s)
        break
    burnString(output)
    if result.len == 0:
      nvRaise("FATAL: age-keygen produced no identity")
    return
  else:
    var buf: array[DekBytes, byte]
    if not urandom(buf):
      nvRaise("FATAL: cannot read random bytes for a data key")
    for b in buf:
      result.add(b.toHex(2).toLowerAscii())

proc loadDeksFromKeys*(repo: string, cfg: GpgConfig): DekTable =
  ## Data keys from keys.* files only.
  let dir = repo / ".vault"
  if not dirExists(dir):
    return
  var candidates: seq[string] = @[]
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    # `.tmp` siblings are crash leftovers. Loading them lets the last name
    # `walkDir` returns replace a published data key.
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    if name.startsWith(KeysFileStem & ".") or
       name == KeysFileStem & ".gpg" or name == KeysFileStem & ".age":
      candidates.add(path)
  for path in candidates:
    var plain = ""
    try:
      plain = decryptToString(cfg, path, false)
    except CatchableError:
      continue
    for line in plain.splitLines:
      let s = line.strip()
      if s.len == 0 or s.startsWith("#"):
        continue
      let parts = s.split('\t')
      if parts.len >= 2:
        result[parts[0]] = parts[1]

type RecordKey = tuple[hash, dek: string]
  ## What a record says about its payload: the SHA-256 of it and the data key
  ## that opens it.

proc loadRecordKeys(repo: string, cfg: GpgConfig): Table[string, RecordKey] =
  ## What the per-entry records carry, and nothing from a key file.
  ##
  ## Per-entry records under `.vault/e/` are the mergeable source.
  ## `.vault/a/` holds the same line, written by a public-key writer that
  ## could not sign. In a vault with a signer nothing here reads it: the next
  ## signed record of an entry would carry a key that anybody may have
  ## planted. Without a signer `a/` is read first and `e/` overwrites it.
  let dir = repo / ".vault"
  if not dirExists(dir):
    return
  let signed = cfg.effectiveSigner != "none"
  for sub in (if signed: @["e"] else: @["a", "e"]):
    # A seal verifies the manifest, then calls this. A cache miss on `e/` must
    # check the signature: otherwise a record swapped in between those calls
    # is the data key the next signed record stores, and the old blob cannot
    # be opened. A decrypt failure that is not a signature failure is another
    # wrap group and is skipped.
    let verify = signed
    let edir = dir / sub
    if symlinkExists(edir):
      nvRaise(&"FATAL: {edir} is a symbolic link; it has to be a directory", 2)
    if not dirExists(edir):
      continue
    var paths: seq[string] = @[]
    for kind, path in walkDir(edir):
      if kind != pcFile:
        continue
      let name = path.extractFilename
      if name.endsWith(".sig"):
        continue
      if not (name.endsWith(".gpg") or name.endsWith(".age")):
        continue
      paths.add(path)
    # A hit is plaintext already read for this inode (dev, ino, size, mtime
    # and ctime). A miss is decrypted below.
    var plains = newSeq[string](paths.len)
    var missing: seq[int] = @[]
    for i, path in paths:
      plains[i] = recalledRecord(cfg, path)
      if plains[i].len == 0:
        missing.add(i)
    if missing.len > 0:
      var batch: seq[string] = @[]
      for i in missing:
        batch.add(paths[i])
      let got = decryptManyToString(cfg, batch, verify)
      for k, i in missing:
        if got[k].err.len == 0:
          plains[i] = got[k].plain
          rememberRecord(cfg, paths[i], plains[i])
        elif verify and ("signature verification failed" in got[k].err or
                         "missing signature" in got[k].err or
                         "signature required" in got[k].err):
          nvRaise(got[k].err)
    for plain in plains:
      for line in plain.splitLines:
        let s = line.strip()
        if s.len == 0 or s.startsWith("#"):
          continue
        let parts = s.split('\t')
        if parts.len >= 6 and parts[5].len > 0:
          result[parts[0]] = (parts[2], parts[5])

proc loadRecordDeks*(repo: string, cfg: GpgConfig): DekTable =
  ## The data keys the per-entry records carry, and nothing from a key file.
  for id, key in loadRecordKeys(repo, cfg):
    result[id] = key.dek

proc loadDeks*(repo: string, cfg: GpgConfig): DekTable =
  ## Merge every data-key this machine can actually open.
  ##
  ## The records come first ([loadRecordDeks]). Grouped `keys.*` files still
  ## fill ids whose record carries no data key, or that have no record yet. A
  ## file that will not decrypt is not an error: it belongs to a group this
  ## machine is not in.
  result = loadRecordDeks(repo, cfg)
  if not dirExists(repo / ".vault"):
    return
  for id, key in loadDeksFromKeys(repo, cfg):
    if id notin result:
      # A key file is not signed, so a data key in a record wins. The key
      # file fills any id the records left without one: an id with no record
      # (a v6 vault mid-migration) and a record whose data-key field is empty.
      result[id] = key

proc payloadsOnDisk(repo, id: string): seq[string] =
  ## The live and the pending payload of `id`, written by either backend.
  for ext in [".gpg", ".age", ".gpg.pending", ".age.pending"]:
    let path = repo / ".vault" / (id & ext)
    if fileExists(path):
      result.add(path)

proc payloadOnDisk*(repo, id: string): bool =
  payloadsOnDisk(repo, id).len > 0

proc spentKeyFiles*(repo: string, cfg: GpgConfig,
                    groups: seq[string] = @[]): seq[string] =
  ## The data-key files whose keys the records already carry.
  ##
  ## A split record holds its entry's data key under a signature. The grouped
  ## key file repeats those keys with no signature, and it is one ciphertext
  ## over every key of its group, so one changed entry replaces the whole
  ## file. A vault with split records therefore keeps no key file.
  ##
  ## A file is not spent while it holds the only copy of a key some payload on
  ## disk still needs. A file this identity cannot open belongs to another
  ## wrap group and is left for a machine in that group.
  ##
  ## With `groups` only the files of those recipient groups are looked at, and
  ## one that holds the key of an id with no record is kept whatever is on
  ## disk: a command that was told to touch some entries prunes nothing else.
  let files = if groups.len == 0: keyFiles(repo, cfg)
              else: groups.mapIt(groupKeysPath(repo, cfg, it)).filterIt(fileExists(it))
  if files.len == 0:
    return
  let recorded = loadRecordKeys(repo, cfg)
  proc needed(id, key: string): bool =
    if id notin recorded:
      return groups.len > 0 or payloadOnDisk(repo, id)
    if recorded[id].dek == key:
      return false
    # A merge can take the record of one side and the payload of the other.
    # The key of that payload is then here and not in the record.
    let there = payloadsOnDisk(repo, id)
    there.len > 0 and not there.anyIt(sha256sum(it) == recorded[id].hash)
  for path in files:
    var plain = ""
    try:
      plain = decryptToString(cfg, path, false)
    except CatchableError:
      continue
    var keep = false
    for line in plain.splitLines:
      let s = line.strip()
      if s.len == 0 or s.startsWith("#"):
        continue
      let parts = s.split('\t')
      if parts.len >= 2 and needed(parts[0], parts[1]):
        keep = true
        break
    burnString(plain)
    if not keep:
      result.add(path)

proc retireKeyFiles*(repo: string, cfg: GpgConfig,
                     groups: seq[string] = @[]): int =
  ## Remove the `spentKeyFiles` and return how many went.
  let spent = spentKeyFiles(repo, cfg, groups)
  for path in spent:
    removeNoted(path)
  if spent.len > 0:
    syncParentDir(repo / ".vault" / "x")
  spent.len

proc saveDeksGrouped*(repo: string, cfg: GpgConfig, deks: DekTable,
                      groupOf: Table[string, string],
                      recipsOf: Table[string, seq[string]],
                      onlyGroups: seq[string] = @[]) =
  ## One key file per recipient group, each encrypted to that group only.
  ##
  ## Written atomically and flushed, because a key file is as load bearing as
  ## the manifest: losing it loses every payload it names. Groups that no
  ## longer hold any entry have their file removed rather than left behind
  ## still able to open blobs.
  let dir = repo / ".vault"
  var byGroup: Table[string, seq[string]]
  for id, dek in deks:
    let gid = groupOf.getOrDefault(id, "default")
    byGroup.mgetOrPut(gid, @[]).add(&"{id}\t{dek}")

  for gid, lines in byGroup:
    if onlyGroups.len > 0 and gid notin onlyGroups:
      continue
    let path = groupKeysPath(repo, cfg, gid)
    var groupLines = lines
    if onlyGroups.len > 0 and fileExists(path):
      # Retain keys for records outside the readable entry view too.
      var merged = initTable[string, string]()
      for line in decryptToString(cfg, path, false).splitLines:
        if line.len == 0 or line.startsWith("#"):
          continue
        let fields = line.split('\t')
        if fields.len >= 2:
          merged[fields[0]] = fields[1]
      for line in lines:
        let fields = line.split('\t')
        merged[fields[0]] = fields[1]
      groupLines = @[]
      for id, key in merged:
        groupLines.add(&"{id}\t{key}")
    let work = privateWorkDir()
    let plainPath = work / "keys.plain"
    var content = "# vault-keys-v6\n"
    for l in groupLines:
      content.add(l & "\n")
    writePrivateFile(plainPath, content)
    let tmp = path & ".tmp"
    try:
      encryptFileTo(cfg, recipsOf.getOrDefault(gid, @[cfg.recipient]),
                    plainPath, tmp, sign = false)
    finally:
      discardPrivate(work)
    syncPath(tmp)
    renameReplace(tmp, path)
    syncParentDir(path)

  # A selected seal updates affected groups without pruning others.
  if onlyGroups.len > 0:
    return

  # Drop key files for groups that no longer have entries.
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if not name.startsWith(KeysFileStem & "."):
      continue
    let stem = name.rsplit('.', maxsplit = 1)[0]      # keys.<gid>
    let gid = if '.' in stem: stem.rsplit('.', maxsplit = 1)[1] else: ""
    if gid.len == 0:
      # The pre-groups flat file. Its keys have just been written into the
      # group files, so keeping it would leave a second copy of every key
      # readable by the default recipient alone.
      if byGroup.len > 0:
        removeNoted(path)
    elif gid notin byGroup:
      # A wrap-subset machine cannot see every group. Leave a file
      # this identity cannot decrypt.
      try:
        discard decryptToString(cfg, path, false)
        removeNoted(path)
      except CatchableError:
        discard

proc ensurePlainDir(dir: string) =
  ## `createDir` follows a symlink. A parent swapped for a symlink would
  ## receive the ciphertext.
  if dir.len == 0 or '\0' in dir or symlinkExists(dir):
    nvRaise(&"FATAL: refusing to write under a symlink: {dir}")
  if not dirExists(dir):
    when defined(windows):
      let fd = privateDirFd(dir, true, false)
      if fd < 0:
        nvRaise(&"FATAL: cannot create {dir}")
      discard posix.close(fd)
    else:
      if posix.mkdir(dir.cstring, 0o700.Mode) != 0 and posix.errno != posix.EEXIST:
        nvRaise(&"FATAL: cannot create {dir}")
  if symlinkExists(dir) or not dirExists(dir):
    nvRaise(&"FATAL: refusing to write under a symlink: {dir}")

proc encryptWithDek*(cfg: GpgConfig, dek, inPath, outPath: string) =
  ## Encrypt a payload under its data key. No recipient is involved, which is
  ## the whole point. Write beside the live blob and rename so a crash
  ## does not truncate the last sealed copy.
  ensurePlainDir(outPath.parentDir)
  let tmp = outPath & ".tmp"
  if cfg.usesAge:
    let recip = ageRecipientForIdentity(dek)
    if recip.len == 0 or recip[0] == '-' or '\0' in recip or '\n' in recip:
      nvRaise("FATAL: invalid age recipient")
    withOwnedFd(tmp, fd):
      let p = nvSpawn(ageBinary(), @["-r", recip, "--", inPath], {poUsePath})
      var none = ""
      let got = exchangeProcess(p, none, fd)
      if got.code != 0 or got.writeErr != 0:
        shredRegular(tmp)
        nvRaise(&"FATAL: age encrypt failed (exit {got.code}):\n{got.err}")
  else:
    # Passphrase on a pipe, never argv: /proc/<pid>/cmdline is world readable.
    withOwnedFd(tmp, fd):
      let p = nvSpawn("gpg",
        @["--batch", "--yes", "--quiet", "--symmetric",
          "--cipher-algo", "AES256", "--passphrase-fd", "0",
          "--pinentry-mode", "loopback",
          "--set-filename", "", "-o", "-", "--", inPath],
        {poUsePath})
      var secret = dek & "\n"
      let got = exchangeProcess(p, secret, fd)
      if got.code != 0 or got.writeErr != 0:
        shredRegular(tmp)
        nvRaise(&"FATAL: gpg symmetric encrypt failed (exit {got.code}):\n{got.err}")
  syncPath(tmp)
  renameReplace(tmp, outPath)
  syncParentDir(outPath)

proc dekStatusProblem*(cfg: GpgConfig, status: string): string =
  ## A successful exit alone also describes an unencrypted literal packet.
  ## Require the backend's symmetric passphrase request and the matching
  ## successful decryption before releasing any output.
  if not cfg.usesAge and (not gpgStatusHas(status, "NEED_PASSPHRASE_SYM") or
      not gpgStatusHas(status, "DECRYPTION_OKAY") or
      gpgStatusHas(status, "DECRYPTION_KEY") or
      gpgStatusHas(status, "DECRYPTION_FAILED")):
    return "FATAL: payload did not decrypt with the entry's symmetric data key"

proc symmetricReader(dek, source: string): Process =
  # The first input line belongs to the passphrase. Never allow a record
  # to contribute any bytes to the ciphertext that follows that line.
  if dek.len == 0 or dek.len > 1024 or dek.find({'\r', '\n', '\0'}) >= 0:
    nvRaise("FATAL: invalid symmetric data key")
  nvSpawn("gpg",
    @["--batch", "--yes", "--quiet", "--decrypt", "--status-fd", "2",
      "--no-auto-key-retrieve", "--no-symkey-cache",
      "--passphrase-fd", "0", "--pinentry-mode", "loopback",
      "-o", "-", "--", source], {poUsePath})

proc decryptWithDekStream*(cfg: GpgConfig, dek, inPath: string,
                           work: var string): Process =
  ## Spawn a decryption of a v6 payload that writes the plaintext to stdout.
  ## For age the data key is an identity file in `work`, a private directory
  ## the caller discards once the process has exited.
  work = ""
  if cfg.usesAge:
    work = privateWorkDir()
    let identFile = work / "identity"
    writePrivateFile(identFile, dek & "\n")
    result = nvSpawn(ageBinary(),
      @["-d", "-i", identFile, "--", inPath], {poUsePath})
  else:
    result = symmetricReader(dek, inPath)
    # A gpg that exits before reading the key fails on its own; the caller
    # still has to reap it, so a closed pipe is not raised from here.
    var secret = dek & "\n"
    try:
      result.inputStream.write(secret)
    except IOError, OSError:
      discard
    burnString(secret)
    try:
      result.inputStream.close()
    except IOError, OSError:
      discard

proc decryptWithDekBytesToString*(cfg: GpgConfig, dek, cipher: string): string =
  ## Feed exactly the bytes whose digest the caller checked. Only an age
  ## identity needs a private file. No payload is opened by name.
  var work = ""
  defer:
    if work.len > 0:
      discardPrivate(work)
  var pending: string
  var p: Process
  if cfg.usesAge:
    work = privateWorkDir()
    let ident = work / "identity"
    writePrivateFile(ident, dek & "\n")
    pending = cipher
    p = nvSpawn(ageBinary(), @["-d", "-i", ident, "--", "-"], {poUsePath})
  else:
    p = symmetricReader(dek, "-")
    pending = dek & "\n" & cipher
  var got = exchangeProcess(p, pending)
  if got.code != 0 or got.writeErr != 0:
    burnString(got.output)
    let backend = if cfg.usesAge: "age" else: "gpg symmetric"
    if got.code == 0:
      nvRaise(&"FATAL: {backend} decrypt failed while sending ciphertext")
    nvRaise(&"FATAL: {backend} decrypt failed (exit {got.code}):\n{got.err}")
  let problem = dekStatusProblem(cfg, got.err)
  if problem.len > 0:
    burnString(got.output)
    nvRaise(problem)
  result = move(got.output)

proc decryptWithDekToString*(cfg: GpgConfig, dek, inPath: string): string =
  ## Open one file for library callers that do not have its bytes.
  decryptWithDekBytesToString(cfg, dek, readFile(inPath))
