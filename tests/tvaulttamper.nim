## Attacks on a vault with a log, and recovery from accidents.
##
## The attacker can write to the repository and holds its whole history, but
## no key. What it plants was signed by this vault once: a record, a payload or
## a writer's log out of an older commit, under its own name or a new one. Each
## of those verifies on its own, so the log is what tells that it is old.
##
## The accidents are the ones a user has to get out of: a command that fails or
## is killed halfway, a log that lost a file, and a state directory that cannot
## be written.
##
## The vaults, the GPG home and the state directories are throwaway. What a
## checkout remembers of the logs lives under NIMVAULT_STATE_DIR, so a second
## directory stands in for a second checkout.

import std/[os, osproc, strutils, strformat, tempfiles, tables, sets, algorithm]
from std/posix import nil
import nimvault/[gpg, manifest, commands, crypto, vaultlog]

# --- fixture ---

proc setupTestGpgHome(): string =
  ## The agent keeps its sockets in this directory and the path of a socket has
  ## a length limit, so the name is short.
  result = createTempDir("nvt_", "_gpg")
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})
  putEnv("GNUPGHOME", result)
  let keyScript = result / "keygen.txt"
  writeFile(keyScript, """
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: NimVault TamperTest
Name-Email: tampertest@nimvault.local
Expire-Date: 0
%commit
""")
  let (output, code) = execCmdEx(&"gpg --batch --gen-key {keyScript.quoteShell}")
  doAssert code == 0, &"GPG keygen failed:\n{output}"

proc getTestKeyId(): string =
  let (output, code) = execCmdEx(
    "gpg --list-keys --keyid-format long --with-colons tampertest@nimvault.local")
  doAssert code == 0, &"GPG list-keys failed:\n{output}"
  for line in output.splitLines:
    if line.startsWith("pub:"):
      let parts = line.split(':')
      if parts.len > 4:
        return parts[4]
  doAssert false, "Could not find test key ID"

proc pinGitIdentity() =
  ## Throwaway repos commit.
  ## A runner with no user.email refuses the commit.
  ## Signing follows the ambient config and is not what these tests check.
  putEnv("GIT_AUTHOR_NAME", "NimVault Test")
  putEnv("GIT_AUTHOR_EMAIL", "test@nimvault.local")
  putEnv("GIT_COMMITTER_NAME", "NimVault Test")
  putEnv("GIT_COMMITTER_EMAIL", "test@nimvault.local")
  putEnv("GIT_CONFIG_COUNT", "1")
  putEnv("GIT_CONFIG_KEY_0", "commit.gpgsign")
  putEnv("GIT_CONFIG_VALUE_0", "false")

proc gitCommit(repo, msg: string) =
  pinGitIdentity()
  let (output, code) = execCmdEx(
    &"git add -A && git commit -m {msg.quoteShell}", workingDir = repo)
  doAssert code == 0, output

proc setupTestRepo(): string =
  result = createTempDir("nvt_", "_repo")
  pinGitIdentity()
  let (output, code) = execCmdEx("git init", workingDir = result)
  doAssert code == 0, output
  writeFile(result / ".gitkeep", "")
  gitCommit(result, "init")

let gpgHome = setupTestGpgHome()
let keyId = getTestKeyId()
# Every log call reads this variable, so it is set before the first vault
# exists. Each vault gets its own directory beneath it.
let stateA = createTempDir("nvt_", "_state")
putEnv("NIMVAULT_STATE_DIR", stateA)

proc useCheckout(state: string) =
  ## The log calls that follow are made by the checkout that keeps its writer
  ## id and the checkpoints it verified in `state`.
  putEnv("NIMVAULT_STATE_DIR", state)

type Vault = tuple[repo: string, cfg: GpgConfig, files: seq[string]]

proc newVault(names: openArray[string]): Vault =
  ## A sealed vault with one tracked file per name, and no log yet.
  result.repo = setupTestRepo()
  result.cfg = GpgConfig(recipient: keyId, root: result.repo)
  createDir(result.repo / "secrets")
  for name in names:
    let path = result.repo / "secrets" / name
    writeFile(path, "value of " & name)
    add(result.repo, path, result.cfg)
    result.files.add(path)
  seal(result.repo, result.cfg)

proc payloadOf(repo: string, cfg: GpgConfig, path: string): string =
  ## The payload of the entry stored for `path`, relative to `.vault/`. Its
  ## record has the same name under `e/`.
  for e in loadManifest(repo, cfg = cfg):
    if resolvePath(cfg, e.path) == path:
      return e.id & cfg.blobExt
  doAssert false, "no entry for " & path

type SealedTwice = tuple[repo: string, cfg: GpgConfig, file, rel, oldRecord,
                         oldPayload, oldHash, newHash: string]

proc sealedTwice(): SealedTwice =
  ## A vault with a log and one entry, sealed once with `value of a.txt` and
  ## once with `the newer value`. The record and the payload of the first seal
  ## come along as bytes, as an older commit holds them.
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let live = vaultDir(repo) / rel
  result = (repo, cfg, files[0], rel, readFile(vaultDir(repo) / "e" / rel),
            readFile(live), sha256sum(live), "")
  writeFile(files[0], "the newer value")
  seal(repo, cfg)
  result.newHash = sha256sum(live)
  doAssert result.newHash != result.oldHash, "the second seal writes a new payload"

proc dummyName(i: int): string =
  toHex(i, 16).toLowerAscii() & ".gpg"

proc dummyVault(n: int): string =
  ## A directory whose `.vault/` holds `n` small files named like payloads.
  ## The log hashes files and never opens them, so no key is involved until
  ## the checkpoint is signed.
  result = createTempDir("nvt_", "_dummy")
  createDir(result / ".vault")
  for i in 0 ..< n:
    writeFile(result / ".vault" / dummyName(i), "dummy payload " & $i)

proc writerIdsOf(repo: string): seq[string] =
  for kind, path in walkDir(logDir(repo)):
    if kind == pcDir and isWriterId(path.extractFilename):
      result.add(path.extractFilename)
  result.sort()

proc logBytes(repo: string): Table[string, string] =
  ## Every regular file of the vault log, by its path under `.vault/log/`. Two
  ## equal tables mean that nothing was appended and nothing was signed.
  let dir = logDir(repo)
  for path in walkDirRec(dir):
    result[relativePath(path, dir)] = readFile(path)

proc segmentsOf(repo, writer: string): seq[string] =
  ## The names in `seg/` of one writer, whatever they are.
  for kind, path in walkDir(logDir(repo) / writer / "seg"):
    result.add(path.extractFilename)
  result.sort()

proc drift(repo: string, cfg: GpgConfig): LogDrift =
  logDrift(loadVaultLog(repo, cfg), diskState(repo))

proc clean(d: LogDrift): bool =
  ## No file contradicts a leaf and no file lacks one.
  d.contradicts == 0 and d.unlogged.len == 0

proc refusal(action: proc()): tuple[code: int, msg: string] =
  ## The exit code and message of the NimvaultError `action` raises. Code 0
  ## means it raised nothing.
  try:
    action()
  except NimvaultError as err:
    result = (code: err.code, msg: err.msg)

proc named(problems: seq[string], text: string): bool =
  for p in problems:
    if text in p:
      return true

proc asNow(repo: string, paths: openArray[string]): seq[LogChange] =
  ## The changes that sign each of `paths` as it is on disk, in the order of
  ## the paths. A path with no file is a removal and carries no hash.
  for p in sorted(paths):
    let file = vaultDir(repo) / p
    let hash = if fileExists(file): sha256sum(file) else: ""
    result.add((p, hash))

proc refusedEverywhere(repo: string, cfg: GpgConfig, path: string,
                       wanted: openArray[string]) =
  ## The commands below stop with exit code 2 and a message that holds each of
  ## `wanted`. The reads would show or restore what an old record says. `seal`
  ## and `rotate` would write it again, under the signature of this user.
  let tries = {
    "get": refusal(proc() = discard get(repo, path, cfg)),
    "unseal": refusal(proc() = unseal(repo, cfg)),
    "seal": refusal(proc() = seal(repo, cfg)),
    "rotate": refusal(proc() = rotate(repo, cfg)),
    "status": refusal(proc() = discard statusReport(repo, cfg)),
    "list": refusal(proc() = discard listReport(repo, cfg))}
  for (name, got) in tries:
    doAssert got.code == 2, &"{name} gave code {got.code}: {got.msg}"
    for text in wanted:
      doAssert text in got.msg, &"{name} does not say `{text}`: {got.msg}"

proc refusesToSign(repo: string, cfg: GpgConfig, path: string) =
  ## With a link at `path`, `log accept` for everything and for that path, and
  ## a reset, raise exit code 1 and leave the log as it is.
  let before = logBytes(repo)
  let tries = {
    "log accept": refusal(proc() = discard logAccept(repo, cfg)),
    "log accept with the path": refusal(proc() =
      discard logAccept(repo, cfg, only = @[path])),
    "log init with reset": refusal(proc() =
      discard logInit(repo, cfg, reset = true))}
  for (name, got) in tries:
    doAssert got.code == 1 and "symbolic link" in got.msg and path in got.msg,
      &"{name} gave code {got.code}: {got.msg}"
  doAssert logBytes(repo) == before, "a refusal to sign a link must not touch the log"

proc acceptsExactly(repo: string, cfg: GpgConfig, how: string,
                    paths: openArray[string]) =
  ## A list trusts records. A public check compares every signed path. Neither
  ## signs anything. Recovery must sign exactly the files named by the check.
  let before = logBytes(repo)
  var expected: seq[string]
  var records: seq[string]
  for p in paths:
    expected.add("vault log: " & how & " " & p)
    if not isPayload(p):
      records.add(p)
  doAssert expected.len > 0
  let got = refusal(proc() = discard listReport(repo, cfg))
  if records.len == 0:
    doAssert got.code == 0, &"a payload alone blocked list: {got.msg}"
  else:
    doAssert got.code == 2, &"code {got.code}: {got.msg}"
    for p in records:
      doAssert (how & " " & p) in got.msg, &"the refusal misses {how} {p}: {got.msg}"
  var pub = cfg
  pub.publicOnly = true
  let report = checkVault(repo, pub)
  doAssert report.keyless and report.anchor == "log"
  doAssert sorted(report.problems) == sorted(expected),
    "reported " & $report.problems & " and not " & $expected
  doAssert logBytes(repo) == before
  let wanted = asNow(repo, paths)
  let signed = logAcceptChanges(repo, cfg)
  doAssert signed == wanted, "signed " & $signed & " and not " & $wanted
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems

proc stoppedBeforeLogging(repo, state: string, action: proc()) =
  ## Run `action`, then put the log and the state directory of this checkout
  ## back to what they were. That is what a command leaves behind that was
  ## killed after it wrote its files and before it appended their leaves.
  let aside = createTempDir("nvt_", "_stop")
  copyDir(logDir(repo), aside / "log")
  copyDir(state, aside / "state")
  action()
  removeDir(logDir(repo))
  copyDir(aside / "log", logDir(repo))
  removeDir(state)
  copyDir(aside / "state", state)
  removeDir(aside)

proc readOnlyDirsHold(): bool =
  ## Whether a directory without write permission refuses a new file. It does
  ## not for root, so a test that needs it asks first.
  let dir = createTempDir("nvt_", "_probe")
  setFilePermissions(dir, {fpUserRead, fpUserExec})
  try:
    writeFile(dir / "file", "")
  except IOError:
    result = true
  setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
  removeDir(dir)

proc signlessGpg(): string =
  ## A directory with a `gpg` that refuses a detached signature and hands every
  ## other call to the real one. gpg signs a record while it encrypts it, so
  ## with this directory first on PATH the checkpoint of the log is the only
  ## thing that cannot be signed.
  result = createTempDir("nvt_", "_shim")
  let real = findExe("gpg")
  doAssert real.len > 0, "gpg is not on PATH"
  writeFile(result / "gpg", """#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--detach-sign" ]; then
    echo "no detached signature from this gpg" >&2
    exit 2
  fi
done
exec """ & real.quoteShell & """ "$@"
""")
  setFilePermissions(result / "gpg", {fpUserRead, fpUserWrite, fpUserExec})

proc stderrOf(action: proc()): string =
  ## What `action` writes to standard error.
  let dir = createTempDir("nvt_", "_err")
  let captured = open(dir / "stderr", fmWrite)
  stderr.flushFile()
  let saved = posix.dup(2)
  doAssert saved >= 0, "cannot duplicate standard error"
  doAssert posix.dup2(captured.getFileHandle(), 2) >= 0,
    "cannot redirect standard error"
  try:
    action()
  finally:
    stderr.flushFile()
    discard posix.dup2(saved, 2)
    discard posix.close(saved)
    captured.close()
  result = readFile(dir / "stderr")
  removeDir(dir)

# --- old records and payloads out of the history ---

proc checkedCopies(repo: string, cfg: GpgConfig, rel, record: string,
                   plants: openArray[string]): ManifestMeta =
  ## The signature authenticates the entry id inside the record. A copy cannot
  ## give that entry a second name or overwrite an entry with another id.
  result = loadManifestMeta(repo, verifySig = true, cfg = cfg)
  doAssert result.unopened == 0 and result.unparsed == 0
  doAssert result.misnamed.len == plants.len, $result.misnamed
  for name in plants:
    let rejected = (name: name.extractFilename, id: rel.splitFile.name)
    doAssert rejected in result.misnamed, $result.misnamed
    doAssert readFile(vaultDir(repo) / name) == record, name

block copiedRecordDoesNotRollAnEntryBack:
  let v = sealedTwice()
  let vdir = vaultDir(v.repo)
  let pending = vdir / (v.rel & ".pending")
  # Test both a plausible entry id and a name that cannot be an id.
  let plants = ["e/aaaaaaaaaaaaaaaa" & v.cfg.blobExt, "e/zzzz" & v.cfg.blobExt]
  for name in plants:
    writeFile(vdir / name, v.oldRecord)
  writeFile(pending, v.oldPayload)

  let meta = checkedCopies(v.repo, v.cfg, v.rel, v.oldRecord, plants)
  doAssert meta.entries.len == 1
  doAssert meta.entries[0].id == v.rel.splitFile.name
  doAssert resolvePath(v.cfg, meta.entries[0].path) == v.file
  doAssert meta.entries[0].hash == v.newHash and meta.entries[0].hash != v.oldHash

  let before = logBytes(v.repo)
  refusedEverywhere(v.repo, v.cfg, v.file,
    ["not in the log " & plants[0], "not in the log " & plants[1]])
  let ck = checkVault(v.repo, v.cfg)
  for name in plants:
    doAssert ("vault log: not in the log " & name) in ck.problems, $ck.problems
    doAssert readFile(vdir / name) == v.oldRecord, name
  doAssert sha256sum(vdir / v.rel) == v.newHash,
    "the live payload must stay the newer one"
  doAssert readFile(pending) == v.oldPayload,
    "the old payload must stay a pending file"
  doAssert logBytes(v.repo) == before, "a refused command must sign nothing"
  doAssert readFile(v.file) == "the newer value", readFile(v.file)

  # A read leaves an unmatched pending payload where it is. Only a write
  # under the vault lock can collect it.
  for name in plants:
    removeFile(vdir / name)
  doAssert get(v.repo, v.file, v.cfg) == "the newer value"
  doAssert readFile(pending) == v.oldPayload
  doAssert logBytes(v.repo) == before
  gc(v.repo, v.cfg, dryRun = true)
  doAssert readFile(pending) == v.oldPayload
  gc(v.repo, v.cfg)
  doAssert not fileExists(pending), "gc must collect an unmatched pending payload"
  doAssert sha256sum(vdir / v.rel) == v.newHash
  doAssert logBytes(v.repo) == before, "pending files are outside the log"
  doAssert clean(drift(v.repo, v.cfg)), $drift(v.repo, v.cfg)
  removeDir(v.repo)
  echo "PASS: an old record under a new name does not roll its entry back"

block copiedRecordDoesNotBringARemovedEntryBack:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let vdir = vaultDir(repo)
  let rel = payloadOf(repo, cfg, files[1])
  let record = readFile(vdir / "e" / rel)
  let payload = readFile(vdir / rel)
  remove(repo, files[1], cfg)
  removeFile(files[1])

  # Under their own names the log calls both files removed and back. So the
  # record gets a new name, and the payload the name of an unfinished write.
  let plant = "e/bbbbbbbbbbbbbbbb" & cfg.blobExt
  let pending = vdir / (rel & ".pending")
  writeFile(vdir / plant, record)
  writeFile(pending, payload)
  let meta = checkedCopies(repo, cfg, rel, record, [plant])
  doAssert meta.entries.len == 1
  doAssert resolvePath(cfg, meta.entries[0].path) == files[0]
  doAssert meta.entries[0].id != rel.splitFile.name

  let before = logBytes(repo)
  refusedEverywhere(repo, cfg, files[1], ["not in the log " & plant])
  doAssert not fileExists(files[1]), "the removed secret must not come back"
  doAssert readFile(vdir / plant) == record
  doAssert not fileExists(vdir / rel) and readFile(pending) == payload,
    "the removed payload must stay a pending file"
  doAssert logBytes(repo) == before, "a refused command must sign nothing"
  echo "PASS: a record under a new name does not bring a removed entry back"

  # `a/` is the one directory whose files may lack a leaf, so the same record
  # stops no command there. It is no entry either until somebody adopts it.
  removeFile(vdir / plant)
  createDir(vdir / "a")
  writeFile(vdir / "a" / rel, record)
  let d = drift(repo, cfg)
  doAssert d.unlogged == @["a/" & rel] and d.contradicts == 0, $d
  unseal(repo, cfg)
  doAssert not fileExists(files[1]), "a fragment must not restore a removed secret"
  doAssert not fileExists(vdir / rel) and readFile(pending) == payload,
    "a fragment must not publish a pending payload"
  let viaGet = refusal(proc() = discard get(repo, files[1], cfg))
  doAssert viaGet.code == 1 and "Not in vault" in viaGet.msg,
    &"get gave code {viaGet.code}: {viaGet.msg}"
  doAssert logBytes(repo) == before, "a read must sign nothing"
  removeDir(repo)
  echo "PASS: a removed record planted under a/ restores nothing"

block copiedRecordDoesNotWriteToTheOldPath:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let vdir = vaultDir(repo)
  let rel = payloadOf(repo, cfg, files[0])
  let record = readFile(vdir / "e" / rel)
  let moved = repo / "secrets" / "moved.txt"
  move(repo, files[0], moved, cfg)
  doAssert not fileExists(files[0]) and fileExists(moved)

  # A move writes the record again and leaves the payload. The old record
  # therefore names the live payload, and only the path in it is old.
  let plant = "e/cccccccccccccccc" & cfg.blobExt
  writeFile(vdir / plant, record)
  let meta = checkedCopies(repo, cfg, rel, record, [plant])
  doAssert meta.entries.len == 1
  doAssert meta.entries[0].id == rel.splitFile.name
  doAssert resolvePath(cfg, meta.entries[0].path) == moved

  let before = logBytes(repo)
  refusedEverywhere(repo, cfg, moved, ["not in the log " & plant])
  let viaOld = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaOld.code == 2,
    &"get of the old path gave code {viaOld.code}: {viaOld.msg}"
  doAssert not fileExists(files[0]),
    "the secret must not be written to the path it left"
  doAssert readFile(moved) == "value of a.txt", readFile(moved)
  doAssert readFile(vdir / plant) == record
  doAssert logBytes(repo) == before, "a refused command must sign nothing"

  removeFile(vdir / plant)
  unseal(repo, cfg)
  doAssert not fileExists(files[0]) and readFile(moved) == "value of a.txt"
  removeDir(repo)
  echo "PASS: a record from before a move does not write to the old path"

block checkPublishesNothingBesideAnOldRecord:
  let v = sealedTwice()
  let vdir = vaultDir(v.repo)
  let record = vdir / "e" / v.rel
  let pending = vdir / (v.rel & ".pending")
  let newRecord = readFile(record)
  writeFile(record, v.oldRecord)
  writeFile(pending, v.oldPayload)

  # The old record names the pending bytes, which is what a seal looks like
  # that was killed before it renamed the payload. A check finishes such a
  # seal, and with files the log does not vouch for it must not.
  let before = logBytes(v.repo)
  var pub = v.cfg
  pub.publicOnly = true
  for reader in [v.cfg, pub]:
    let ck = checkVault(v.repo, reader)
    doAssert ck.keyless == reader.publicOnly
    doAssert named(ck.problems, "vault log: changed e/" & v.rel), $ck.problems
    doAssert fileExists(pending) and readFile(pending) == v.oldPayload,
      "a check must leave the pending payload where it is"
    doAssert sha256sum(vdir / v.rel) == v.newHash,
      "a check must not replace the live payload"
    doAssert logBytes(v.repo) == before, "a check must not sign an old record"

  writeFile(record, newRecord)
  let whole = checkVault(v.repo, v.cfg)
  doAssert whole.problems.len == 0, $whole.problems
  doAssert get(v.repo, v.file, v.cfg) == "the newer value"
  removeDir(v.repo)
  echo "PASS: a check beside an old record publishes nothing and signs nothing"

# --- symbolic links ---

block linksAreNotTakenForFiles:
  let (repo, cfg, files) = newVault(["a.txt"])
  let vdir = vaultDir(repo)
  let aside = createTempDir("nvt_", "_aside")
  let rel = payloadOf(repo, cfg, files[0])
  let twin = aside / "twin"
  copyFile(vdir / rel, twin)
  let planted = "0123456789abcdef" & cfg.blobExt

  createSymlink(twin, vdir / planted)
  let start = refusal(proc() = discard logInit(repo, cfg))
  doAssert start.code == 1 and "symbolic link" in start.msg and
           planted in start.msg, &"code {start.code}: {start.msg}"
  doAssert not logEnabled(repo), "a refused log init must leave no log"
  removeFile(vdir / planted)
  discard logInit(repo, cfg)
  echo "PASS: log init refuses a vault that holds a link"

  # The link leads to the bytes the log signed. It is refused all the same:
  # what it leads to can change while nothing in the vault does.
  removeFile(vdir / rel)
  createSymlink(twin, vdir / rel)
  let swapped = drift(repo, cfg)
  doAssert swapped.changed == @[rel] and swapped.contradicts == 1, $swapped
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 2 and ("changed " & rel) in viaGet.msg,
    &"get gave code {viaGet.code}: {viaGet.msg}"
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: changed " & rel), $ck.problems
  refusesToSign(repo, cfg, rel)
  removeFile(vdir / rel)
  copyFile(twin, vdir / rel)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  echo "PASS: a logged payload replaced by a link to its copy is changed"

  # A regular file under `a/` may lack a leaf. A link there may not.
  createDir(vdir / "a")
  for name in [planted, "a/" & planted]:
    createSymlink(twin, vdir / name)
    let d = drift(repo, cfg)
    doAssert d.stray == @[name] and d.unlogged.len == 0, $d
    let viaList = refusal(proc() = discard listReport(repo, cfg))
    doAssert viaList.code == 2 and ("not in the log " & name) in viaList.msg,
      &"list gave code {viaList.code}: {viaList.msg}"
    refusesToSign(repo, cfg, name)
    removeFile(vdir / name)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  echo "PASS: a link no leaf names stops a command and is never signed"

  # The next append writes `tail` and `checkpoint` under these names first.
  let own = logDir(repo) / writerIdsOf(repo)[0]
  let outside = aside / "outside"
  writeFile(outside, "not for the log\n")
  for name in ["tail", CheckpointName]:
    createSymlink(outside, own / (name & ".tmp"))
  let before = logBytes(repo)
  writeFile(files[0], "an edited value")
  seal(repo, cfg)
  doAssert readFile(outside) == "not for the log\n",
    "an append must not write through a link: " & readFile(outside)
  for name in ["tail", CheckpointName]:
    doAssert fileExists(own / name) and not symlinkExists(own / name),
      name & " must be a regular file"
    doAssert not symlinkExists(own / (name & ".tmp")), name & ".tmp is still a link"
  doAssert logBytes(repo) != before, "the seal appends to the log"
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  echo "PASS: an append replaces a link at a temporary log name"

  for name in ["tail", CheckpointName]:
    moveFile(own / name, aside / name)
    createSymlink(aside / name, own / name)
    let got = refusal(proc() = discard loadVaultLog(repo, cfg))
    doAssert got.code == 2 and (name & " is a symbolic link") in got.msg,
      &"a link at {name} gave code {got.code}: {got.msg}"
    removeFile(own / name)
    moveFile(aside / name, own / name)
  moveDir(logDir(repo), aside / "log")
  createSymlink(aside / "log", logDir(repo))
  let whole = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert whole.code == 2 and ".vault/log is a symbolic link" in whole.msg,
    &"code {whole.code}: {whole.msg}"
  let viaRead = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaRead.code == 2, &"get gave code {viaRead.code}: {viaRead.msg}"
  removeFile(logDir(repo))
  moveDir(aside / "log", logDir(repo))
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  doAssert get(repo, files[0], cfg) == "an edited value"
  removeDir(aside)
  removeDir(repo)
  echo "PASS: a log that is a link, or holds one, does not load"

# --- logs that are started again, cut or broken ---

block aRestoredWriterCannotJoinANewEpoch:
  # Both checkouts write before the reset. The second writer's old files
  # contradict the new log. Restoring its checkpoint as well must stop the
  # read, even on a clone that has never pinned a checkpoint.
  #
  # Exercise both a readable log and one the reset cannot verify.
  for broken in [false, true]:
    let (repo, cfg, files) = newVault(["a.txt"])
    let vdir = vaultDir(repo)
    let rel = payloadOf(repo, cfg, files[0])
    let aside = createTempDir("nvt_", "_aside")
    let stateB = createTempDir("nvt_", "_state")
    discard logInit(repo, cfg)
    let first = localWriter(repo, create = false)

    useCheckout(stateB)
    writeFile(files[0], "from the second checkout")
    seal(repo, cfg)
    let second = localWriter(repo, create = false)
    doAssert second.len > 0 and second != first
    copyDir(logDir(repo) / second, aside / "log")
    let oldPayload = readFile(vdir / rel)
    let oldRecord = readFile(vdir / "e" / rel)

    useCheckout(stateA)
    writeFile(files[0], "from the first checkout")
    seal(repo, cfg)
    doAssert writerIdsOf(repo) == sorted([first, second]), $writerIdsOf(repo)
    let oldEpoch = loadVaultLog(repo, cfg).epoch
    if broken:
      writeFile(logDir(repo) / second / CheckpointName, "not a signed note\n")
      let got = refusal(proc() = discard loadVaultLog(repo, cfg))
      doAssert got.code == 2, &"code {got.code}: {got.msg}"
    discard logInit(repo, cfg, reset = true)
    doAssert writerIdsOf(repo) == @[first], $writerIdsOf(repo)
    let fresh = loadVaultLog(repo, cfg)
    doAssert fresh.epoch != oldEpoch and fresh.clock == 1 and fresh.gap == 0
    doAssert clean(drift(repo, cfg)), $drift(repo, cfg)

    writeFile(vdir / rel, oldPayload)
    writeFile(vdir / "e" / rel, oldRecord)
    # First restore just the old bytes. Both readers can identify the drift.
    let stateC = createTempDir("nvt_", "_state")
    for state in [stateA, stateC]:
      useCheckout(state)
      let log = loadVaultLog(repo, cfg)
      doAssert log.writers.len == 1 and log.epoch == fresh.epoch
      let d = logDrift(log, diskState(repo))
      doAssert d.changed == sorted([rel, "e/" & rel]) and d.contradicts == 2,
        &"broken = {broken}: the old files must be changed ones: " & $d
      let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
      doAssert viaGet.code == 2 and ("changed " & rel) in viaGet.msg and
               ("changed e/" & rel) in viaGet.msg,
        &"broken = {broken}: get gave code {viaGet.code}: {viaGet.msg}"
    # Start the clone with empty pins again. Restore the second writer's
    # original, intact checkpoint even in the damaged-log case.
    forgetLog(repo)
    doAssert not logRemembered(repo)
    copyDir(aside / "log", logDir(repo) / second)
    doAssert writerIdsOf(repo) == sorted([first, second])
    for state in [stateA, stateC]:
      useCheckout(state)
      let pinned = state == stateA
      let expected = if pinned: "is not from the vault log this checkout verified"
                     else: "belongs to another epoch"
      let viaLoad = refusal(proc() = discard loadVaultLog(repo, cfg))
      doAssert viaLoad.code == 2 and expected in viaLoad.msg, viaLoad.msg
      let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
      doAssert viaGet.code == 2 and expected in viaGet.msg, viaGet.msg
      let viaRepin = refusal(proc() = logRepin(repo, cfg))
      doAssert viaRepin.code == 2 and "belongs to another epoch" in viaRepin.msg,
        viaRepin.msg
      doAssert logRemembered(repo) == pinned, "a failed repin must leave pins alone"
    useCheckout(stateA)
    for dir in [stateB, stateC, aside, repo]:
      removeDir(dir)
  echo "PASS: both readers refuse a restored log from an old epoch"

block gapInTheSegments:
  let dir = dummyVault(800)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  doAssert logInit(dir, cfg) == 800
  let own = localWriter(dir, create = false)
  let seg = logDir(dir) / own / "seg"
  let three = @["000000", "000001", "000002"]
  doAssert segmentsOf(dir, own) == three, $segmentsOf(dir, own)

  # A segment is a log file as well, so a link in its place does not load.
  let aside = createTempDir("nvt_", "_aside")
  moveFile(seg / "000001", aside / "000001")
  createSymlink(aside / "000001", seg / "000001")
  let linked = refusal(proc() = discard loadVaultLog(dir, cfg))
  doAssert linked.code == 2 and "000001 is a symbolic link" in linked.msg,
    &"code {linked.code}: {linked.msg}"
  removeFile(seg / "000001")

  # Without it the log has a gap, and a reset is the way out. The link stands
  # where the reset writes the segment before it renames it into place.
  let outside = aside / "outside"
  writeFile(outside, "not for the log\n")
  createSymlink(outside, seg / "000001.tmp")
  let gap = refusal(proc() = discard loadVaultLog(dir, cfg))
  doAssert gap.code == 2 and "not consecutive" in gap.msg,
    &"code {gap.code}: {gap.msg}"
  doAssert logInit(dir, cfg, reset = true) == 800
  doAssert segmentsOf(dir, own) == three, $segmentsOf(dir, own)
  doAssert readFile(outside) == "not for the log\n",
    "a reset must not write through a link: " & readFile(outside)
  doAssert clean(drift(dir, cfg)), $drift(dir, cfg)
  # Without its pins the checkout verifies the signature as well.
  forgetLog(dir)
  doAssert loadVaultLog(dir, cfg).writers[0].leaves.len == 800
  echo "PASS: a log with a missing segment does not load and a reset repairs it"

  # Fewer files need fewer segments. The ones past the gap go too: a load
  # refuses a segment that does not follow the one before it.
  removeFile(seg / "000001")
  for i in 300 ..< 800:
    removeFile(dir / ".vault" / dummyName(i))
  let again = refusal(proc() = discard loadVaultLog(dir, cfg))
  doAssert again.code == 2, &"code {again.code}: {again.msg}"
  doAssert logInit(dir, cfg, reset = true) == 300
  doAssert segmentsOf(dir, own) == @["000000"], $segmentsOf(dir, own)
  doAssert clean(drift(dir, cfg)), $drift(dir, cfg)
  writeFile(dir / ".vault" / dummyName(300), "one more payload")
  doAssert logAccept(dir, cfg) == 1
  doAssert clean(drift(dir, cfg)), $drift(dir, cfg)
  removeDir(aside)
  removeDir(dir)
  echo "PASS: a reset leaves the segments the new log needs and no other"

block brokenCheckpointOfAnotherWriter:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let stateB = createTempDir("nvt_", "_state")
  useCheckout(stateB)
  writeFile(files[0], "from the second checkout")
  seal(repo, cfg)
  let second = localWriter(repo, create = false)
  useCheckout(stateA)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)

  # Half a checkpoint, as a transfer that was cut short leaves it.
  let checkpoint = logDir(repo) / second / CheckpointName
  let whole = readFile(checkpoint)
  writeFile(checkpoint, whole[0 ..< whole.len div 2])
  let before = logBytes(repo)

  # A writer with no secret key encrypts a new file to public keys and reads
  # nothing the log vouches for, so the break is not in its way.
  var pub = cfg
  pub.publicOnly = true
  let extra = repo / "secrets" / "extra.txt"
  writeFile(extra, "from a runner")
  let viaAdd = refusal(proc() = add(repo, extra, pub))
  doAssert viaAdd.code == 0, &"a public-key add gave code {viaAdd.code}: {viaAdd.msg}"
  var added: seq[string] = @[]
  for id in appendRecordIds(repo):
    added.add(id & cfg.blobExt)
    added.add("a/" & id & cfg.blobExt)
  added.sort()
  doAssert added.len == 2, "the add leaves one fragment: " & $added
  doAssert logBytes(repo) == before, "a public-key add must leave the log alone"

  # Everybody who reads the log sees the break.
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 2 and second in viaGet.msg,
    &"get gave code {viaGet.code}: {viaGet.msg}"
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 2 and second in viaSeal.msg,
    &"seal gave code {viaSeal.code}: {viaSeal.msg}"
  let ck = checkVault(repo, pub)
  doAssert ck.keyless and ck.anchor == "log", $ck
  doAssert named(ck.problems, "vault log " & second), $ck.problems
  doAssert logBytes(repo) == before, "a refused command must sign nothing"

  # With the checkpoint back, the files of the add wait for a keyed writer and
  # stop nobody.
  writeFile(checkpoint, whole)
  let d = drift(repo, cfg)
  doAssert d.unlogged == added and d.contradicts == 0, $d
  doAssert get(repo, files[0], cfg) == "from the second checkout"
  let fixed = checkVault(repo, pub)
  doAssert fixed.problems.len == 0, $fixed.problems
  removeDir(stateB)
  removeDir(repo)
  echo "PASS: a broken log stops every reader and no public-key add"

# --- commands that fail or are killed ---

block failingCommandLogsWhatItWrote:
  # A vault without a seal-key marker needs a new stub. A directory where
  # its temporary file goes stops the seal after both records are written.
  let repo = setupTestRepo()
  let cfg = GpgConfig(recipient: keyId, root: repo)
  createDir(repo / "secrets")
  let a = repo / "secrets" / "a.txt"
  let b = repo / "secrets" / "b.txt"
  for path in [a, b]:
    writeFile(path, "the first value")
    add(repo, path, cfg)
  let entries = loadManifest(repo, verifySig = true, cfg = cfg)
  doAssert entries.len == 2
  saveManifest(repo, entries, cfg, envelope = true)
  let unmarked = loadManifestMeta(repo, verifySig = true, cfg = cfg)
  doAssert unmarked.envelope and unmarked.sealKey.len == 0
  doAssert unmarked.entries.len == 2
  discard logInit(repo, cfg)
  let recordA = "e/" & payloadOf(repo, cfg, a)
  let recordB = "e/" & payloadOf(repo, cfg, b)
  let logged = loadVaultLog(repo, cfg).state
  let inTheWay = manifestPath(repo, cfg) & ".tmp"
  createDir(inTheWay)

  writeFile(a, "the second value of a")
  writeFile(b, "the second value of b")
  let failed = refusal(proc() = seal(repo, cfg))
  doAssert failed.code == 1 and "refusing to write" in failed.msg,
    &"a seal that cannot write the stub gave code {failed.code}: {failed.msg}"
  let after = loadVaultLog(repo, cfg)
  for name in [recordA, recordB]:
    doAssert after.state[name] != logged[name],
      "the seal wrote " & name & " before it failed, and the log has to say so"
  doAssert clean(logDrift(after, diskState(repo))), $logDrift(after, diskState(repo))
  doAssert get(repo, a, cfg) == "the second value of a"
  echo "PASS: a seal that fails halfway raises its own error and logs its files"

  # When the checkpoint cannot be signed either, the error of the seal is
  # still the one to raise. The log gets a warning, and the files wait for
  # `log accept`.
  writeFile(a, "the third value of a")
  let path = getEnv("PATH")
  let shim = signlessGpg()
  var both: tuple[code: int, msg: string]
  # Renew both records even though the second plaintext has not changed.
  var noise = ""
  putEnv("PATH", shim & ":" & path)
  try:
    noise = stderrOf(proc() =
      both = refusal(proc() = seal(repo, cfg, force = true)))
  finally:
    putEnv("PATH", path)
  doAssert both.code == 1 and "refusing to write" in both.msg,
    &"the seal must raise its own error, not code {both.code}: {both.msg}"
  doAssert "the vault log was not updated" in noise,
    "the signer that failed is a warning on standard error: " & noise
  let left = drift(repo, cfg)
  doAssert recordA in left.changed and recordB in left.changed, $left
  acceptsExactly(repo, cfg, "changed", left.changed)

  # Out of the way, the next seal finishes what the two others began.
  removeDir(inTheWay)
  seal(repo, cfg)
  doAssert get(repo, a, cfg) == "the third value of a"
  doAssert get(repo, b, cfg) == "the second value of b"
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  removeDir(shim)
  echo "PASS: a failing seal raises its own error when the signer fails too"

  if readOnlyDirsHold():
    let extra = repo / "secrets" / "extra.txt"
    writeFile(extra, "an extra value")
    writeFile(a, "the fourth value of a")
    let payloads = payloadBlobHashes(repo)
    let before = diskState(repo)
    let signed = logBytes(repo)
    setFilePermissions(entryDir(repo), {fpUserRead, fpUserExec})
    let viaSeal = refusal(proc() = seal(repo, cfg))
    let viaAdd = refusal(proc() = add(repo, extra, cfg))
    setFilePermissions(entryDir(repo), {fpUserRead, fpUserWrite, fpUserExec})
    for (name, got) in {"seal": viaSeal, "add": viaAdd}:
      doAssert got.code == 1 and "refusing to write" in got.msg,
        &"{name} with no way to write a record gave code {got.code}: {got.msg}"

    # Neither failed operation leaves a new payload or a changed record.
    doAssert payloadBlobHashes(repo) == payloads
    doAssert diskState(repo) == before
    doAssert logBytes(repo) == signed
    doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
    doAssert get(repo, a, cfg) == "the third value of a"
    let missing = refusal(proc() = discard get(repo, extra, cfg))
    doAssert missing.code == 1 and "Not in vault" in missing.msg, missing.msg
    # Give gc an actual orphan and verify the exact file logged and removed.
    let orphan = "0123456789abcdef" & cfg.blobExt
    doAssert orphan notin before
    writeFile(vaultDir(repo) / orphan, "orphan without a record")
    let adopted = logAcceptChanges(repo, cfg)
    doAssert adopted == asNow(repo, [orphan]), $adopted
    doAssert payloadBlobHashes(repo).len == payloads.len + 1
    gc(repo, cfg)
    doAssert not fileExists(vaultDir(repo) / orphan)
    doAssert payloadBlobHashes(repo) == payloads and diskState(repo) == before
    doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
    add(repo, extra, cfg)
    seal(repo, cfg)
    doAssert get(repo, a, cfg) == "the fourth value of a"
    doAssert get(repo, extra, cfg) == "an extra value"
    doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
    let done = checkVault(repo, cfg)
    doAssert done.problems.len == 0, $done.problems
    echo "PASS: a seal and an add that cannot write a record leave a usable vault"
  else:
    echo "SKIP: a seal and an add that cannot write a record " &
         "(this user writes into a read-only directory)"
  removeDir(repo)

block signerFailureInsideAnExceptBranch:
  # A command that fails warns about the log. One that succeeds while its
  # caller handles an error has not failed, so a checkpoint that cannot be
  # signed is an error there and not a warning.
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let orphan = "0123456789abcdef" & cfg.blobExt
  writeFile(vaultDir(repo) / orphan, "a payload no record names")
  doAssert logAccept(repo, cfg) == 1

  let path = getEnv("PATH")
  let shim = signlessGpg()
  var got: tuple[code: int, msg: string]
  var noise = ""
  putEnv("PATH", shim & ":" & path)
  try:
    raise newException(ValueError, "an error the caller handles")
  except ValueError:
    noise = stderrOf(proc() =
      got = refusal(proc() = gc(repo, cfg)))
  finally:
    putEnv("PATH", path)
  doAssert got.code == 1 and "gpg sign failed" in got.msg,
    &"a gc that cannot sign gave code {got.code}: {got.msg}"
  doAssert "was not updated" notin noise,
    "the failure is raised and not turned into a warning: " & noise
  doAssert not fileExists(vaultDir(repo) / orphan), "gc removed the orphan"

  acceptsExactly(repo, cfg, "missing", [orphan])
  doAssert get(repo, files[0], cfg) == "value of a.txt"
  removeDir(shim)
  removeDir(repo)
  echo "PASS: a command called while an error is handled raises when it cannot sign"

block commandStoppedBeforeItLogged:
  # A command writes its files first and appends their leaves last. Killed in
  # between, it leaves files the log does not know, and nothing can tell them
  # from files that somebody planted. So the next command stops, and a user who
  # knows what happened goes on with `log accept`.
  let own = createTempDir("nvt_", "_state")
  useCheckout(own)
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let relA = payloadOf(repo, cfg, files[0])
  let relB = payloadOf(repo, cfg, files[1])

  writeFile(files[0], "a edited")
  writeFile(files[1], "b edited")
  stoppedBeforeLogging(repo, own, proc() = seal(repo, cfg))
  acceptsExactly(repo, cfg, "changed", [relA, "e/" & relA, relB, "e/" & relB])
  doAssert get(repo, files[0], cfg) == "a edited"
  doAssert get(repo, files[1], cfg) == "b edited"
  echo "PASS: log accept takes over the files of a seal that was killed"

  let extra = repo / "secrets" / "extra.txt"
  writeFile(extra, "an extra value")
  stoppedBeforeLogging(repo, own, proc() = add(repo, extra, cfg))
  let relX = payloadOf(repo, cfg, extra)
  acceptsExactly(repo, cfg, "not in the log", [relX, "e/" & relX])
  doAssert get(repo, extra, cfg) == "an extra value"

  stoppedBeforeLogging(repo, own, proc() = remove(repo, extra, cfg))
  acceptsExactly(repo, cfg, "missing", [relX, "e/" & relX])
  let gone = refusal(proc() = discard get(repo, extra, cfg))
  doAssert gone.code == 1 and "Not in vault" in gone.msg,
    &"get gave code {gone.code}: {gone.msg}"
  echo "PASS: log accept takes over an add and a removal that were killed"

  # The leaves go to disk before the checkpoint that counts them. Killed
  # between the two, the log ends in leaves that nobody signed, and they say
  # nothing.
  let tail = logDir(repo) / writerIdsOf(repo)[0] / "tail"
  var unsigned = ""
  writeFile(files[0], "a edited again")
  stoppedBeforeLogging(repo, own, proc() =
    seal(repo, cfg)
    unsigned = readFile(tail))
  writeFile(tail, unsigned)
  let torn = loadVaultLog(repo, cfg)
  doAssert torn.writers[0].trailing == 2,
    "the payload and the record have a leaf each: " & $torn.writers[0].trailing
  acceptsExactly(repo, cfg, "changed", [relA, "e/" & relA])
  # A log where the accept signed the two unsigned leaves as well has none
  # trailing either, so the number of signed leaves decides.
  let mended = loadVaultLog(repo, cfg).writers[0]
  doAssert mended.trailing == 0 and
           mended.leaves.len == torn.writers[0].leaves.len + 2,
    "the accept replaces the unsigned leaves and signs none of them: " &
    $mended.leaves.len & " signed after " & $torn.writers[0].leaves.len
  doAssert get(repo, files[0], cfg) == "a edited again"
  useCheckout(stateA)
  removeDir(own)
  removeDir(repo)
  echo "PASS: leaves without a checkpoint say nothing and the next append replaces them"

# --- a checkout that cannot remember ---

block stateThatCannotBeWritten:
  if not readOnlyDirsHold():
    echo "SKIP: a state directory that cannot be written " &
         "(this user writes into a read-only directory)"
    break stateThatCannotBeWritten
  let locked = createTempDir("nvt_", "_state")
  setFilePermissions(locked, {fpUserRead, fpUserExec})
  let (repo, cfg, files) = newVault(["a.txt"])
  var pub = cfg
  pub.publicOnly = true

  # The writer id has to outlive the command: with a new one each time, every
  # write would start one more log.
  useCheckout(locked)
  let start = refusal(proc() = discard logInit(repo, cfg))
  doAssert start.code == 1 and "writer id" in start.msg,
    &"log init gave code {start.code}: {start.msg}"
  doAssert not logEnabled(repo), "a refused log init must leave no log"
  useCheckout(stateA)
  discard logInit(repo, cfg)
  let before = logBytes(repo)

  # Reading needs no state. What is lost is the comparison with a run before
  # this one, and a warning says so.
  useCheckout(locked)
  var value = ""
  var ck: CheckResult
  let noise = stderrOf(proc() =
    value = get(repo, files[0], cfg)
    ck = checkVault(repo, pub))
  doAssert value == "value of a.txt", value
  doAssert ck.keyless and ck.anchor == "log" and ck.problems.len == 0, $ck
  doAssert "will not notice a vault log that goes back" in noise,
    "the warning says what is lost: " & noise
  let rel = payloadOf(repo, cfg, files[0])
  let live = vaultDir(repo) / rel
  let good = readFile(live)
  writeFile(live, good & "x")
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 1 and
           "The vault blob may have been tampered with." in viaGet.msg,
    &"get gave code {viaGet.code}: {viaGet.msg}"
  doAssert readFile(live) == good & "x" and logBytes(repo) == before
  doAssert not logRemembered(repo)
  ck = checkVault(repo, pub)
  doAssert ck.keyless and ck.anchor == "log"
  doAssert ck.problems == @["vault log: changed " & rel], $ck.problems
  doAssert readFile(live) == good & "x" and logBytes(repo) == before
  doAssert not logRemembered(repo)
  for kind, path in walkDir(locked):
    doAssert false, "a read created " & $kind & " at " & path
  writeFile(live, good)
  echo "PASS: get and a keyless check work without a state directory to write"

  let untouched = diskState(repo)
  writeFile(files[0], "an edited value")
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 1 and "writer id" in viaSeal.msg,
    &"seal gave code {viaSeal.code}: {viaSeal.msg}"
  doAssert logBytes(repo) == before, "without a writer id there is no append"

  # A checkout that cannot keep a writer id must stop before its first write.
  doAssert diskState(repo) == untouched
  doAssert readFile(live) == good
  doAssert not fileExists(live & ".pending")
  doAssert readFile(files[0]) == "an edited value"
  doAssert get(repo, files[0], cfg) == "value of a.txt"
  doAssert not logRemembered(repo)
  useCheckout(stateA)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  # A writable checkout can seal. Stop it between the files and the log so
  # recovery has to sign exactly this record and its payload.
  stoppedBeforeLogging(repo, stateA, proc() = seal(repo, cfg))
  acceptsExactly(repo, cfg, "changed", [rel, "e/" & rel])
  doAssert get(repo, files[0], cfg) == "an edited value"
  setFilePermissions(locked, {fpUserRead, fpUserWrite, fpUserExec})
  removeDir(locked)
  removeDir(repo)
  echo "PASS: a write that needs a writer id fails when the id cannot be kept"

# Cleanup
removeDir(stateA)
removeDir(gpgHome)
delEnv("NIMVAULT_STATE_DIR")
delEnv("GNUPGHOME")
echo "All vault tamper tests passed."
