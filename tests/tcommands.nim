## Integration tests for nimvault commands.
##
## Creates a temp git repo with a throwaway GPG key, runs full workflow:
## add -> list -> seal -> status -> unseal -> rm
## Also tests blob hash integrity and path safety.

import std/[os, osproc, strutils, strformat, tempfiles, posix, tables, json, streams]
import nimvault/[gpg, manifest, commands, lock, crypto, dek, vaultrepo]

proc setupTestGpgHome(): string =
  result = createTempDir("nimvault_int_", "_gpg")
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})
  putEnv("GNUPGHOME", result)
  let keyScript = result / "keygen.txt"
  writeFile(keyScript, """
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: NimVault IntTest
Name-Email: inttest@nimvault.local
Expire-Date: 0
%commit
""")
  let (output, code) = execCmdEx(&"gpg --batch --gen-key {keyScript.quoteShell}")
  doAssert code == 0, &"GPG keygen failed:\n{output}"

proc getTestKeyId(): string =
  let (output, code) = execCmdEx("gpg --list-keys --keyid-format long --with-colons inttest@nimvault.local")
  doAssert code == 0, &"GPG list-keys failed:\n{output}"
  for line in output.splitLines:
    if line.startsWith("pub:"):
      let parts = line.split(':')
      if parts.len > 4:
        return parts[4]
  doAssert false, "Could not find test key ID"

proc pinGitIdentity() =
  ## Throwaway repos commit and merge.
  ## A runner with no user.email refuses the commit, the clone is empty,
  ## and the next assertion reports a missing record.
  ## Signing follows the ambient config and is not what these tests check.
  putEnv("GIT_AUTHOR_NAME", "NimVault Test")
  putEnv("GIT_AUTHOR_EMAIL", "test@nimvault.local")
  putEnv("GIT_COMMITTER_NAME", "NimVault Test")
  putEnv("GIT_COMMITTER_EMAIL", "test@nimvault.local")
  putEnv("GIT_CONFIG_COUNT", "1")
  putEnv("GIT_CONFIG_KEY_0", "commit.gpgsign")
  putEnv("GIT_CONFIG_VALUE_0", "false")

proc gitCommit(repo, msg: string) =
  ## A discarded failure leaves HEAD where it was.
  pinGitIdentity()
  let (output, code) = execCmdEx(
    &"git add -A && git commit -m {msg.quoteShell}", workingDir = repo)
  doAssert code == 0, output

proc execDeadline(command: string, args: openArray[string],
                  timeoutMs: int): tuple[output: string, exitCode: int] =
  ## GNU `timeout` is coreutils. macOS CI has no such binary, so the
  ## shell exits 127 and gpg never starts. `waitForExit` is the deadline:
  ## it kills the child, and the output is read after the child is gone.
  let p = startProcess(command, args = args,
                       options = {poStdErrToStdOut, poUsePath})
  result.exitCode = p.waitForExit(timeoutMs)
  result.output = p.outputStream.readAll()
  p.close()
  if result.exitCode == 128 + cint(SIGKILL):
    result.output.add("killed after " & $timeoutMs & " ms\n")

proc setupTestRepo(): string =
  result = createTempDir("nimvault_repo_", "_test")
  pinGitIdentity()
  let (_, code) = execCmdEx("git init", workingDir = result)
  doAssert code == 0
  # Create initial commit so git rev-parse works
  writeFile(result / ".gitkeep", "")
  gitCommit(result, "init")

# Setup
let gpgHome = setupTestGpgHome()
let keyId = getTestKeyId()
let repo = setupTestRepo()
let cfg = GpgConfig(recipient: keyId)

# Create a test secret file inside the repo (simulating an absolute path target)
let secretDir = repo / "secrets"
createDir(secretDir)
let secretPath = secretDir / "api_key.txt"
writeFile(secretPath, "sk-test-12345-secret-key")

block addFile:
  add(repo, secretPath, cfg)
  let entries = loadManifest(repo)
  doAssert entries.len == 1, "Should have 1 entry after add"
  doAssert resolvePath(cfg, entries[0].path) == secretPath
  let blobPath = vaultDir(repo) / &"{entries[0].id}.gpg"
  doAssert fileExists(blobPath), "Blob file should exist"
  # v2: hash should be populated
  doAssert entries[0].hash.len == 64, "Blob hash should be SHA-256 (64 hex chars)"
  echo "PASS: add (with blob hash)"

block getSingleEntry:
  # `get` must return exactly the plaintext with nothing else on the stream:
  # its whole purpose is to be read by another program.
  let got = get(repo, secretPath, cfg, allowUnsigned = true)
  doAssert got == "sk-test-12345-secret-key", "get returned: " & got
  echo "PASS: get returns plaintext"

block getLeavesNothingBehind:
  # Unlike unseal, get must not materialise anything. Remove the plaintext and
  # confirm get still answers from the blob without recreating the file.
  let saved = readFile(secretPath)
  removeFile(secretPath)
  let got = get(repo, secretPath, cfg, allowUnsigned = true)
  doAssert got == saved, "get should read the blob, not the file"
  doAssert not fileExists(secretPath), "get must not write the entry to disk"
  writeFile(secretPath, saved)
  echo "PASS: get writes nothing to disk"

block getRejectsUnknownPath:
  var raised = false
  try:
    discard get(repo, repo / "secrets" / "nope.txt", cfg, allowUnsigned = true)
  except CatchableError:
    raised = true
  doAssert raised, "get should refuse a path that is not in the vault"
  echo "PASS: get refuses an untracked path"

block getDetectsTamperedBlob:
  # The integrity check is why get repeats unseal's guards rather than trusting
  # the blob: a caller reading one secret needs it as much as one reading all.
  let entries = loadManifest(repo)
  let blobPath = vaultDir(repo) / &"{entries[0].id}.gpg"
  let original = readFile(blobPath)
  writeFile(blobPath, original & "tamper")
  var raised = false
  try:
    discard get(repo, secretPath, cfg, allowUnsigned = false)
  except CatchableError:
    raised = true
  doAssert raised, "get should refuse a blob whose hash does not match"
  writeFile(blobPath, original)
  echo "PASS: get detects a tampered blob"

block unsealSelective:
  # Selective unseal must restore what was named and nothing else. Seal first
  # so the plaintext can be removed and its return observed.
  seal(repo, cfg)
  let secondPath = secretDir / "other.txt"
  writeFile(secondPath, "second-secret-value")
  add(repo, secondPath, cfg)
  seal(repo, cfg)

  let firstSaved = readFile(secretPath)
  removeFile(secretPath)
  removeFile(secondPath)

  unseal(repo, cfg, allowUnsigned = true, only = @[secretPath])
  doAssert fileExists(secretPath), "named entry should be restored"
  doAssert readFile(secretPath) == firstSaved
  doAssert not fileExists(secondPath), "unnamed entry must NOT be restored"
  echo "PASS: unseal restores only the named entry"

  unseal(repo, cfg, allowUnsigned = true)
  doAssert fileExists(secondPath), "bare unseal should restore everything"
  echo "PASS: bare unseal still restores all"

  # Leave the vault as this block found it: later blocks assert on the entry
  # count, so a fixture that adds an entry has to take it away again.
  remove(repo, secondPath, cfg)
  removeFile(secondPath)

block unsealSelectorMustMatch:
  # A selector matching nothing is an error: unsealing zero files and reporting
  # success is indistinguishable from having done the work.
  var raised = false
  try:
    unseal(repo, cfg, allowUnsigned = true, only = @[repo / "secrets" / "absent.txt"])
  except CatchableError:
    raised = true
  doAssert raised, "a selector matching nothing should raise"
  echo "PASS: unseal rejects a selector that matches nothing"

block unsealDirectorySelector:
  # Naming a directory restores everything beneath it.
  removeFile(secretPath)
  unseal(repo, cfg, allowUnsigned = true, only = @[secretDir])
  doAssert fileExists(secretPath), "directory selector should cover its entries"
  echo "PASS: unseal accepts a directory selector"

block listEntries:
  list(repo, cfg)
  echo "PASS: list (visual check above)"

block sealEntries:
  seal(repo, cfg)
  # Verify manifest is v2 with hashes
  let entries = loadManifest(repo)
  doAssert entries.len == 1
  doAssert entries[0].hash.len == 64, "Seal should produce v2 manifest with hashes"
  echo "PASS: seal (signed, v2 manifest)"

block statusCheck:
  status(repo, cfg)
  echo "PASS: status (visual check above)"

block unsealEntries:
  # Remove the plaintext, then unseal (with signature + hash verification)
  removeFile(secretPath)
  doAssert not fileExists(secretPath)
  unseal(repo, cfg)
  doAssert fileExists(secretPath), "Secret should be restored after unseal"
  doAssert readFile(secretPath) == "sk-test-12345-secret-key"
  echo "PASS: unseal round-trip (verified)"

block moveEntry:
  let newPath = secretDir / "api_key_moved.txt"
  move(repo, secretPath, newPath, cfg)
  let entries = loadManifest(repo)
  doAssert entries.len == 1
  doAssert resolvePath(cfg, entries[0].path) == newPath
  doAssert fileExists(newPath)
  doAssert not fileExists(secretPath)
  # Move back for rm test
  move(repo, newPath, secretPath, cfg)
  echo "PASS: move"

block removeEntry:
  remove(repo, secretPath, cfg)
  let entries = loadManifest(repo)
  doAssert entries.len == 0, "Should have 0 entries after rm"
  echo "PASS: rm"

# --- Root-relative mode tests (pixi_envs parity) ---
block rootRelativeWorkflow:
  ## With root set to repo, paths are stored relative to root and resolved back.
  let rootRepo = setupTestRepo()
  let rootCfg = GpgConfig(recipient: keyId, root: rootRepo)
  let rootSecretDir = rootRepo / "conda"
  createDir(rootSecretDir)
  let rootSecretPath = rootSecretDir / "CLAUDE.md"
  writeFile(rootSecretPath, "# project claude config")

  # Add using root-relative path
  add(rootRepo, rootSecretPath, rootCfg)
  var entries = loadManifest(rootRepo)
  doAssert entries.len == 1
  doAssert entries[0].path == "conda/CLAUDE.md", &"Expected relative path, got: {entries[0].path}"
  doAssert resolvePath(rootCfg, entries[0].path) == rootSecretPath
  doAssert entries[0].hash.len == 64, "Root-relative add should store blob hash"
  echo "PASS: root-relative add"

  # Seal and unseal round-trip
  seal(rootRepo, rootCfg)
  removeFile(rootSecretPath)
  doAssert not fileExists(rootSecretPath)
  unseal(rootRepo, rootCfg)
  doAssert fileExists(rootSecretPath)
  doAssert readFile(rootSecretPath) == "# project claude config"
  echo "PASS: root-relative seal/unseal"

  # Move within root
  let rootNewPath = rootSecretDir / "CLAUDE_moved.md"
  move(rootRepo, rootSecretPath, rootNewPath, rootCfg)
  entries = loadManifest(rootRepo)
  doAssert entries[0].path == "conda/CLAUDE_moved.md"
  move(rootRepo, rootNewPath, rootSecretPath, rootCfg)
  echo "PASS: root-relative move"

  # Remove
  remove(rootRepo, rootSecretPath, rootCfg)
  entries = loadManifest(rootRepo)
  doAssert entries.len == 0
  echo "PASS: root-relative rm"

  removeDir(rootRepo)
  echo "PASS: root-relative workflow (pixi_envs parity)"

# --- Directory support tests ---
block addDirectory:
  ## Test adding a directory recursively.
  let dirRepo = setupTestRepo()
  let dirCfg = GpgConfig(recipient: keyId)

  # Create a directory tree with multiple files
  let testDir = createTempDir("nimvault_testdir_", "_tmp")
  let subDir = testDir / "subdir"
  createDir(subDir)
  writeFile(testDir / "file1.txt", "content 1")
  writeFile(testDir / "file2.txt", "content 2")
  writeFile(subDir / "file3.txt", "content 3")
  writeFile(subDir / "file4.txt", "content 4")

  # Add the directory
  addDir(dirRepo, testDir, dirCfg)
  var entries = loadManifest(dirRepo)
  doAssert entries.len == 4, &"Should have 4 entries after addDir, got {entries.len}"
  echo "PASS: addDir (4 files)"

  # Verify all entries are files with hashes
  for e in entries:
    doAssert e.kind == ekFile, "All entries should be files"
    doAssert e.hash.len == 64, "All entries should have SHA-256 hashes"

  # Seal
  seal(dirRepo, dirCfg)
  entries = loadManifest(dirRepo)
  doAssert entries.len == 4
  echo "PASS: seal with directory entries"

  # Unseal and verify
  # First remove all plaintext files
  removeDir(testDir)
  createDir(testDir)
  doAssert not fileExists(testDir / "file1.txt")

  unseal(dirRepo, dirCfg)
  doAssert fileExists(testDir / "file1.txt")
  doAssert fileExists(testDir / "file2.txt")
  doAssert fileExists(subDir / "file3.txt")
  doAssert fileExists(subDir / "file4.txt")
  doAssert readFile(testDir / "file1.txt") == "content 1"
  doAssert readFile(subDir / "file3.txt") == "content 3"
  echo "PASS: unseal restores directory structure"

  # Remove directory from vault (recursive)
  proc removeDirFromVault(dir: string) =
    for kind, path in walkDir(dir, relative = false):
      case kind
      of pcFile, pcLinkToFile:
        remove(dirRepo, path, dirCfg)
      of pcDir, pcLinkToDir:
        removeDirFromVault(path)
      else:
        discard

  removeDirFromVault(testDir)

  entries = loadManifest(dirRepo)
  doAssert entries.len == 0, "Should have 0 entries after removing all files"
  echo "PASS: remove all directory files"

  # Cleanup
  removeDir(testDir)
  removeDir(dirRepo)
  echo "PASS: directory workflow"

# --- Path safety tests ---
block pathSafetyInUnseal:
  ## Verify that isPathSafe catches traversal attempts.
  let safeCfg = GpgConfig(recipient: keyId, root: "/tmp/fakerepo")
  doAssert isPathSafe(safeCfg, "secrets/key.txt"), "Normal path should pass"
  doAssert not isPathSafe(safeCfg, "../../etc/passwd"), "Traversal should fail"
  doAssert not isPathSafe(safeCfg, "../outside/file"), "Parent escape should fail"
  echo "PASS: path safety validation"

# --- Incremental seal ---
# These blocks own their fixture: the shared `repo` above is emptied by the
# directory teardown, and an incremental seal only means anything with entries.
let incRepo = setupTestRepo()
let incCfg = GpgConfig(recipient: keyId)
let incDir = incRepo / "secrets"
createDir(incDir)
let incA = incDir / "alpha.txt"
let incB = incDir / "beta.txt"
writeFile(incA, "alpha-secret-value")
writeFile(incB, "beta-secret-value")
add(incRepo, incA, incCfg)
add(incRepo, incB, incCfg)

proc incBlobs(): seq[(string, string, string)] =
  for e in loadManifest(incRepo):
    result.add((e.id, e.path, readFile(vaultDir(incRepo) / &"{e.id}.gpg")))

block sealSkipsUnchangedFiles:
  ## Encryption is not deterministic, so re-sealing an untouched file used to
  ## produce a different blob and a diff across the whole vault.
  seal(incRepo, incCfg)
  let before = incBlobs()
  doAssert before.len == 2, "fixture should hold two entries"

  seal(incRepo, incCfg)
  for (id, _, blob) in before:
    doAssert readFile(vaultDir(incRepo) / &"{id}.gpg") == blob,
      &"blob {id} changed although its plaintext did not"
  echo "PASS: re-seal leaves unchanged blobs byte for byte"

block sealRewritesOnlyTheChangedFile:
  let before = incBlobs()
  writeFile(incA, "alpha-secret-value-CHANGED")
  seal(incRepo, incCfg)

  var changed = 0
  for (id, path, blob) in before:
    let now = readFile(vaultDir(incRepo) / &"{id}.gpg")
    if resolvePath(incCfg, path) == incA:
      doAssert now != blob, "the edited file should have a fresh blob"
      changed.inc
    else:
      doAssert now == blob, &"untouched {path} should keep its blob"
  doAssert changed == 1, "exactly one blob should have been rewritten"
  echo "PASS: seal rewrites only the changed file"

block sealForceRewritesEverything:
  let before = incBlobs()
  seal(incRepo, incCfg, force = true)
  for (id, _, blob) in before:
    doAssert readFile(vaultDir(incRepo) / &"{id}.gpg") != blob,
      &"--force should have re-encrypted {id}"
  echo "PASS: --force re-encrypts every blob"

block sealRepairsMissingAndCorruptBlobs:
  ## A skip must not survive a blob that is gone or corrupted.
  seal(incRepo, incCfg)
  let entries = loadManifest(incRepo)
  let victim = vaultDir(incRepo) / &"{entries[0].id}.gpg"
  removeFile(victim)
  seal(incRepo, incCfg)
  doAssert fileExists(victim), "seal should re-create a missing blob"

  let tampered = vaultDir(incRepo) / &"{entries[1].id}.gpg"
  writeFile(tampered, readFile(tampered) & "tamper")
  let broken = readFile(tampered)
  seal(incRepo, incCfg)
  doAssert readFile(tampered) != broken,
    "seal should replace a blob whose hash no longer matches"
  echo "PASS: seal repairs missing and corrupted blobs"

block sealKeyTracksEncryptionTarget:
  ## Unchanged plaintext still owes a new blob when the recipient moves.
  let a = GpgConfig(recipient: "KEY-A", backend: "gpg", signer: "gpg")
  let b = GpgConfig(recipient: "KEY-B", backend: "gpg", signer: "gpg")
  doAssert sealKey(a) != sealKey(b), "a different recipient must change the key"
  doAssert sealKey(a) == sealKey(a), "the same config must be stable"

  var c = a
  c.backend = "age"
  doAssert sealKey(a) != sealKey(c), "a different backend must change the key"

  seal(incRepo, incCfg)
  let meta = loadManifestMeta(incRepo, cfg = incCfg)
  doAssert meta.sealKey == sealKey(incCfg), "manifest should record the seal key"
  echo "PASS: seal key tracks the encryption target"

block sealKeyChangeRewrapsRecordsAndKeepsKeyedPayloads:
  ## The whole point of recording the key: a rotation must not be skipped.
  ## A payload under its own data key names no recipient and no signer, so
  ## what a changed seal key owes is a new record, not a new payload.
  seal(incRepo, incCfg)
  let before = incBlobs()
  var recordsBefore: seq[(string, string)] = @[]
  for (id, _, _) in before:
    recordsBefore.add((id, readFile(findEntryFile(incRepo, incCfg, id))))
  let deksBefore = loadDeks(incRepo, incCfg)

  var rotated = incCfg
  rotated.signer = "none"
  doAssert sealKey(rotated) != sealKey(incCfg)
  seal(incRepo, rotated)
  for (id, _, blob) in before:
    doAssert readFile(vaultDir(incRepo) / &"{id}.gpg") == blob,
      &"a changed seal key must not re-encrypt data-keyed payload {id}"
  for (id, rec) in recordsBefore:
    doAssert readFile(findEntryFile(incRepo, rotated, id)) != rec,
      &"a changed seal key must write record {id} again"
  doAssert loadDeks(incRepo, rotated) == deksBefore,
    "wrapping the records again must keep every data key"
  doAssert loadManifestMeta(incRepo, cfg = rotated).sealKey == sealKey(rotated),
    "the stub must record the new seal key"
  doAssert checkVault(incRepo, rotated).problems.len == 0

  # The new key is recorded, so the next seal has nothing left to do.
  var recordsAfter: seq[(string, string)] = @[]
  for (id, _, _) in before:
    recordsAfter.add((id, readFile(findEntryFile(incRepo, rotated, id))))
  seal(incRepo, rotated)
  for (id, rec) in recordsAfter:
    doAssert readFile(findEntryFile(incRepo, rotated, id)) == rec,
      &"a second seal under the same key must leave record {id} alone"
  echo "PASS: a seal-key change rewraps records and keeps keyed payloads"

block sealKeyChangeReencryptsPayloadWithoutDataKey:
  ## A payload encrypted straight to the recipient has that recipient inside
  ## it. A changed seal key still owes such a payload a new blob.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let legacy = d / "legacy.txt"
  writeFile(legacy, "sealed-straight-to-the-recipient")
  ensureVaultDir(r)
  let id = genId()
  let blob = crypto.blobPath(r, c, id)
  encryptFile(c, legacy, blob)
  let entry: VaultEntry = (id, storePath(c, legacy, r), sha256sum(blob), ekFile,
                           sha256sum(legacy))
  saveManifest(r, @[entry], c, sealKey(c))
  doAssert loadDeks(r, c).len == 0, "the fixture entry must have no data key"
  let blobBefore = readFile(blob)

  var moved = c
  moved.signer = "none"
  seal(r, moved)
  doAssert readFile(blob) != blobBefore,
    "a payload with no data key must be re-encrypted when the seal key moves"
  doAssert loadDeks(r, moved).hasKey(id), "the re-encrypted payload gets a data key"
  doAssert get(r, legacy, moved, allowUnsigned = true) ==
    "sealed-straight-to-the-recipient"
  removeDir(r)
  echo "PASS: a seal-key change re-encrypts a payload that has no data key"


block sealLeavesManifestAloneWhenNothingChanged:
  ## The manifest is encrypted and signed, so rewriting it is a change in its
  ## own right: a no-op seal would still leave a modified file in git.
  seal(incRepo, incCfg)
  let mpath = manifestPath(incRepo, incCfg)
  let before = readFile(mpath)
  seal(incRepo, incCfg)
  doAssert readFile(mpath) == before,
    "a seal that changed nothing must not rewrite the manifest"

  writeFile(incB, "beta-secret-value-CHANGED")
  var bId = ""
  for e in loadManifest(incRepo):
    if resolvePath(incCfg, e.path) == incB:
      bId = e.id
  let epath = findEntryFile(incRepo, incCfg, bId)
  let ebefore = if epath.len > 0 and fileExists(epath): readFile(epath) else: ""
  seal(incRepo, incCfg)
  if epath.len > 0 and fileExists(epath):
    doAssert readFile(epath) != ebefore,
      "a real change must rewrite that entry's record"
  else:
    doAssert readFile(mpath) != before,
      "a real change must still be recorded"
  echo "PASS: no-op seal leaves the manifest untouched"

block vaultLockExcludesAnotherProcess:
  ## fcntl records are per process, so this has to fork to mean anything.
  ## The child writes one byte after it takes the lock and waits for one
  ## byte before it releases. A fixed sleep raced when the child was slow.
  var heldPipe, dropPipe: array[2, cint]
  doAssert pipe(heldPipe) == 0, "pipe failed"
  doAssert pipe(dropPipe) == 0, "pipe failed"
  let pid = fork()
  if pid == 0:
    discard close(heldPipe[0])
    discard close(dropPipe[1])
    var held = acquire(incRepo)
    var mark: char = '1'
    doAssert write(heldPipe[1], addr mark, 1) == 1
    discard close(heldPipe[1])
    doAssert read(dropPipe[0], addr mark, 1) == 1
    discard close(dropPipe[0])
    release(held)
    quit(0)
  doAssert pid > 0, "fork failed"
  discard close(heldPipe[1])
  discard close(dropPipe[0])
  var mark: char
  doAssert read(heldPipe[0], addr mark, 1) == 1 and mark == '1',
    "child did not take the lock"
  discard close(heldPipe[0])

  var raised = false
  try:
    var mine = acquire(incRepo, timeoutMs = 300)
    release(mine)
  except CatchableError:
    raised = true
  mark = '1'
  doAssert write(dropPipe[1], addr mark, 1) == 1
  discard close(dropPipe[1])
  var status: cint
  discard waitpid(pid, status, 0)
  doAssert raised, "a second process must not get the lock while it is held"
  doAssert WIFEXITED(status) and WEXITSTATUS(status) == 0, "child failed"

  # Once the holder is gone the lock is free again, with nothing to clean up.
  var after = acquire(incRepo, timeoutMs = 1000)
  release(after)
  echo "PASS: vault lock excludes another process"


block checkCatchesBlobManifestDesync:
  ## The failure this reproduces actually happened: a blob was committed
  ## without the manifest recording its hash. `status` compares plaintext and
  ## saw nothing wrong; the entry would only have failed at unseal time, on a
  ## machine where the plaintext no longer exists.
  seal(incRepo, incCfg)
  let clean = checkVault(incRepo, incCfg)
  doAssert clean.problems.len == 0, "a freshly sealed vault should be consistent"
  doAssert clean.checked == 2

  let entries = loadManifest(incRepo)
  let blob = vaultDir(incRepo) / &"{entries[0].id}.gpg"
  let good = readFile(blob)
  writeFile(blob, good & "drift")

  let drifted = checkVault(incRepo, incCfg)
  doAssert drifted.problems.len == 1, "check should flag the drifted blob"
  doAssert "does not match" in drifted.problems[0]

  # status is deliberately unchanged here: it answers a different question.
  doAssert "[in-sync]" in statusReport(incRepo, incCfg),
    "status compares plaintext and should still call this in-sync"

  writeFile(blob, good)
  doAssert checkVault(incRepo, incCfg).problems.len == 0

  removeFile(blob)
  let missing = checkVault(incRepo, incCfg)
  doAssert missing.problems.len == 1 and "no blob" in missing.problems[0]
  seal(incRepo, incCfg)
  doAssert checkVault(incRepo, incCfg).problems.len == 0,
    "seal should have rebuilt the missing blob"
  echo "PASS: check catches blob/manifest desync that status cannot"


# --- v6 envelope keys ---
block v6SealWrapsPayloadsUnderDataKeys:
  ## The recipient used to be baked into every blob, so adding a machine meant
  ## re-encrypting the whole vault. v6 gives each payload a data key, and the
  ## entry's record carries it, encrypted to the recipients.
  seal(incRepo, incCfg)
  doAssert keyFiles(incRepo, incCfg).len == 0,
    "split records carry the data keys; seal must not write a key file"

  let deks = loadDeks(incRepo, incCfg)
  let entries = loadManifest(incRepo)
  doAssert deks.len == entries.len, "every entry should have a data key"
  for e in entries:
    doAssert deks.hasKey(e.id), &"no data key for {e.path}"
    doAssert deks[e.id].len > 0

  # Distinct keys per file: a leak of one opens one.
  var seen: seq[string] = @[]
  for _, k in deks:
    doAssert k notin seen, "data keys must not be shared between entries"
    seen.add(k)
  echo "PASS: v6 seal wraps each payload under its own data key"

block v6RoundTrips:
  writeFile(incA, "alpha-v6-value")
  writeFile(incB, "beta-v6-value")
  seal(incRepo, incCfg)
  doAssert get(incRepo, incA, incCfg, allowUnsigned = true) == "alpha-v6-value"

  removeFile(incA)
  removeFile(incB)
  unseal(incRepo, incCfg, allowUnsigned = true)
  doAssert readFile(incA) == "alpha-v6-value"
  doAssert readFile(incB) == "beta-v6-value"
  echo "PASS: v6 payloads round-trip through get and unseal"

block v6CheckStillVerifiesBlobs:
  doAssert checkVault(incRepo, incCfg).problems.len == 0
  let entries = loadManifest(incRepo)
  let blob = vaultDir(incRepo) / &"{entries[0].id}.gpg"
  let good = readFile(blob)
  writeFile(blob, good & "drift")
  doAssert checkVault(incRepo, incCfg).problems.len == 1,
    "check must still catch a drifted v6 blob"
  writeFile(blob, good)
  echo "PASS: check works on enveloped blobs"

block rotateRewrapsKeysAndLeavesPayloadsAlone:
  ## The point of the format change: adding or rotating a recipient must not
  ## rewrite payloads.
  seal(incRepo, incCfg)
  let entries = loadManifest(incRepo)
  var before: seq[(string, string)] = @[]
  for e in entries:
    before.add((e.id, readFile(vaultDir(incRepo) / &"{e.id}.gpg")))
  var recordsBefore: seq[(string, string)] = @[]
  for e in entries:
    recordsBefore.add((e.id, readFile(findEntryFile(incRepo, incCfg, e.id))))
  let deksBefore = loadDeks(incRepo, incCfg)

  rotate(incRepo, incCfg)

  for (id, blob) in before:
    doAssert readFile(vaultDir(incRepo) / &"{id}.gpg") == blob,
      &"rewrapping must not touch payload {id}"
  for (id, rec) in recordsBefore:
    doAssert readFile(findEntryFile(incRepo, incCfg, id)) != rec,
      &"the record of {id} carries the data key and should have been rewritten"
  doAssert keyFiles(incRepo, incCfg).len == 0,
    "rewrapping must not bring a key file back"
  let deksAfter = loadDeks(incRepo, incCfg)
  for id, k in deksBefore:
    doAssert deksAfter[id] == k, "rewrapping must preserve the data keys"
  doAssert get(incRepo, incA, incCfg, allowUnsigned = true) == "alpha-v6-value"
  echo "PASS: rotate rewraps keys and leaves every payload alone"

block rekeyReencryptsEverything:
  let entries = loadManifest(incRepo)
  var before: seq[(string, string)] = @[]
  for e in entries:
    before.add((e.id, readFile(vaultDir(incRepo) / &"{e.id}.gpg")))
  let deksBefore = loadDeks(incRepo, incCfg)

  rotate(incRepo, incCfg, rekey = true)

  for (id, blob) in before:
    doAssert readFile(vaultDir(incRepo) / &"{id}.gpg") != blob,
      &"rekey must re-encrypt payload {id}"
  let deksAfter = loadDeks(incRepo, incCfg)
  for id, k in deksBefore:
    doAssert deksAfter[id] != k, "rekey must mint fresh data keys"
  doAssert get(incRepo, incA, incCfg, allowUnsigned = true) == "alpha-v6-value"
  doAssert checkVault(incRepo, incCfg).problems.len == 0
  echo "PASS: rekey re-encrypts every payload under fresh keys"

block staleDataKeysAreDropped:
  ## A key that outlives its entry is the means to read a blob nobody kept.
  let extra = incDir / "gamma.txt"
  writeFile(extra, "gamma-secret")
  add(incRepo, extra, incCfg)
  seal(incRepo, incCfg)
  let withGamma = loadDeks(incRepo, incCfg)
  doAssert withGamma.len == 3

  remove(incRepo, extra, incCfg)
  seal(incRepo, incCfg)
  doAssert loadDeks(incRepo, incCfg).len == 2,
    "seal should drop the data key for a removed entry"
  echo "PASS: data keys for removed entries are dropped"


# --- per-path recipient groups ---
block wrapRulesSelectRecipients:
  ## First matching rule wins and order is precedence, so a specific rule has
  ## to be able to sit above the general one.
  var c = GpgConfig(recipient: "DEFAULT")
  c.wraps = @["~/.ssh/**:LAPTOP", "**:LAPTOP,TERRA"]
  doAssert recipientsFor(c, "~/.ssh/id_ed25519") == @["LAPTOP"]
  doAssert recipientsFor(c, "~/.config/app.toml") == @["LAPTOP", "TERRA"]

  # A trailing slash means everything beneath.
  var c2 = GpgConfig(recipient: "DEFAULT")
  c2.wraps = @["~/.claude/:LAPTOP"]
  doAssert recipientsFor(c2, "~/.claude/settings.json") == @["LAPTOP"]
  doAssert recipientsFor(c2, "~/.other/settings.json") == @["DEFAULT"]

  # `*` does not span separators; `**` does.
  var c3 = GpgConfig(recipient: "DEFAULT")
  c3.wraps = @["~/x/*:A"]
  doAssert recipientsFor(c3, "~/x/one") == @["A"]
  doAssert recipientsFor(c3, "~/x/deep/one") == @["DEFAULT"]

  # No rules at all is the pre-groups behaviour.
  let plain = GpgConfig(recipient: "ONLY")
  doAssert recipientsFor(plain, "anything") == @["ONLY"]

  # `**/mine.txt` matches a root-level name, not only `dir/mine.txt`.
  var c4 = GpgConfig(recipient: "DEFAULT")
  c4.wraps = @["**/mine.txt:LAPTOP", "**:BOTH"]
  doAssert recipientsFor(c4, "mine.txt") == @["LAPTOP"]
  doAssert recipientsFor(c4, "dir/mine.txt") == @["LAPTOP"]

  # `?` is a literal, not a regex optional.
  var c5 = GpgConfig(recipient: "DEFAULT")
  c5.wraps = @["file?.txt:A", "**:B"]
  doAssert recipientsFor(c5, "file?.txt") == @["A"]
  doAssert recipientsFor(c5, "fil.txt") == @["B"]

  # Documented ~/ wrap still matches a root-relative stored path.
  var c6 = GpgConfig(recipient: "DEFAULT", root: "/tmp/repo")
  c6.wraps = @["~/.ssh/**:LAPTOP", "**:LAPTOP,TERRA"]
  doAssert recipientsFor(c6, ".ssh/id_ed25519") == @["LAPTOP"]

  # A persona path is sealed to that key and the owner, and to nobody else.
  var persona = GpgConfig(recipient: "OWNER")
  persona.wraps = @["personas/mosswell/**:MOSSWELL,OWNER", "**:OWNER"]
  doAssert recipientsFor(persona, "personas/mosswell/note.md") ==
           @["MOSSWELL", "OWNER"]
  doAssert wrapMatch(persona, "personas/mosswell/note.md").rule ==
           "personas/mosswell/**"
  doAssert recipientsFor(persona, "personas/other/note.md") == @["OWNER"]
  doAssert wrapMatch(persona, "personas/other/note.md").rule == "**"

  # A matching rule that names nobody must fail, not fall through to the owner.
  var nobody = GpgConfig(recipient: "OWNER")
  nobody.wraps = @["personas/mosswell/**:"]
  var emptyRule = false
  try:
    discard recipientsFor(nobody, "personas/mosswell/note.md")
  except CatchableError as e:
    emptyRule = true
    doAssert "no recipient" in e.msg
  doAssert emptyRule, "an empty wrap rule must fail"
  nobody.wraps = @["other/**:"]
  doAssert recipientsFor(nobody, "personas/mosswell/note.md") == @["OWNER"]
  echo "PASS: wrap rules select recipients by path"

block groupIdDependsOnTheSetNotTheSpelling:
  doAssert groupId(@["B", "A"]) == groupId(@["A", "B"])
  doAssert groupId(@["A", "A", "B"]) == groupId(@["A", "B"])
  doAssert groupId(@["A"]) != groupId(@["A", "B"])
  echo "PASS: group id depends on the recipient set alone"

block groupsSplitKeyFilesAndGateReadability:
  ## The property the whole feature exists for: a machine holding only some
  ## recipients decrypts only the entries meant for it. Modelled here with a
  ## second GPG key, since that is what a second machine is.
  let otherHome = setupTestGpgHome()   # switches GNUPGHOME
  let otherKey = getTestKeyId()
  # Encrypting to another machine needs its public key here, which is the
  # real-world step too: exchange public keys, keep the private ones apart.
  let otherPub = otherHome / "other.pub"
  let (_, expCode) = execCmdEx(&"gpg --batch --yes --export --armor -o {otherPub.quoteShell} {otherKey}")
  doAssert expCode == 0, "exporting the other public key failed"
  putEnv("GNUPGHOME", gpgHome)
  let (impOut, impCode) = execCmdEx(&"gpg --batch --import {otherPub.quoteShell}")
  doAssert impCode == 0, "importing the other public key failed:\n" & impOut
  # The other machine needs this writer's public key to verify records.
  let selfPub = gpgHome / "self.pub"
  let (_, expSelf) = execCmdEx(&"gpg --batch --yes --export --armor -o {selfPub.quoteShell} {keyId}")
  doAssert expSelf == 0
  putEnv("GNUPGHOME", otherHome)
  let (impSelfOut, impSelf) = execCmdEx(&"gpg --batch --import {selfPub.quoteShell}")
  doAssert impSelf == 0, "importing the writer public key failed:\n" & impSelfOut
  putEnv("GNUPGHOME", gpgHome)
  # Trust is not the point of this test; --trust-model always is already used.

  let gRepo = setupTestRepo()
  var gCfg = GpgConfig(recipient: keyId)
  let gDir = gRepo / "secrets"
  createDir(gDir)
  let mine = gDir / "mine.txt"
  let shared = gDir / "shared.txt"
  writeFile(mine, "laptop-only-secret")
  writeFile(shared, "shared-secret")
  add(gRepo, mine, gCfg)
  add(gRepo, shared, gCfg)

  # mine.txt to this key only; everything else to both.
  gCfg.wraps = @[&"**/mine.txt:{keyId}", &"**:{keyId},{otherKey}"]
  seal(gRepo, gCfg)

  # Two groups. Each record is sealed to its own group, and no key file
  # stands beside them holding the keys of a whole group in one ciphertext.
  doAssert keyFiles(gRepo, gCfg).len == 0,
    "a vault with split records must not keep key files"
  doAssert groupId(recipientsFor(gCfg, storePath(gCfg, mine, gRepo))) !=
           groupId(recipientsFor(gCfg, storePath(gCfg, shared, gRepo))),
    "the two entries must fall into different recipient groups"

  # This machine holds keyId, so it reads both.
  doAssert loadDeks(gRepo, gCfg).len == 2
  doAssert get(gRepo, mine, gCfg, allowUnsigned = true) == "laptop-only-secret"

  # A machine holding only otherKey reads the shared entry and not the other.
  putEnv("GNUPGHOME", otherHome)
  let asOther = loadDeks(gRepo, gCfg)
  doAssert asOther.len == 1,
    &"the other machine should open exactly the shared group, got {asOther.len}"
  let sharedId = block:
    var found = ""
    putEnv("GNUPGHOME", gpgHome)
    for e in loadManifest(gRepo):
      if resolvePath(gCfg, e.path) == shared:
        found = e.id
    putEnv("GNUPGHOME", otherHome)
    found
  doAssert asOther.hasKey(sharedId), "the shared entry must be readable"

  putEnv("GNUPGHOME", gpgHome)
  doAssert checkVault(gRepo, gCfg).problems.len == 0

  # A wrap-subset add must not delete laptop-only records (c4hg).
  putEnv("GNUPGHOME", otherHome)
  let fromOther = gDir / "from-other.txt"
  writeFile(fromOther, "box-secret")
  add(gRepo, fromOther, gCfg)
  putEnv("GNUPGHOME", gpgHome)
  doAssert get(gRepo, mine, gCfg, allowUnsigned = true) == "laptop-only-secret",
    "subset add must keep unread split records"
  doAssert loadDeks(gRepo, gCfg).len >= 2

  removeDir(gRepo)
  removeDir(otherHome)
  echo "PASS: groups gate what each machine can open"


block gcRemovesOrphanBlobsOnly:
  ## An orphan is a readable copy of a secret that nothing tracks, so nothing
  ## will ever rotate or remove it.
  seal(incRepo, incCfg)
  doAssert orphans(incRepo, incCfg).len == 0, "a sealed vault has no orphans"

  # A blob left behind by an interrupted mutation.
  let stray = vaultDir(incRepo) / "deadbeefdeadbeef.gpg"
  writeFile(stray, "not a real blob")
  let found = orphans(incRepo, incCfg)
  doAssert found.len == 1 and found[0] == stray, "the stray should be found"

  # The manifest, the key files and live blobs must never be touched.
  let entries = loadManifest(incRepo)
  let liveBlob = vaultDir(incRepo) / &"{entries[0].id}.gpg"
  let liveBefore = readFile(liveBlob)
  let keyCount = keyFiles(incRepo, incCfg).len

  gc(incRepo, incCfg, dryRun = true)
  doAssert fileExists(stray), "a dry run must not remove anything"

  gc(incRepo, incCfg)
  doAssert not fileExists(stray), "gc should remove the orphan"
  doAssert fileExists(manifestPath(incRepo, incCfg)), "manifest must survive"
  doAssert keyFiles(incRepo, incCfg).len == keyCount, "key files must survive"
  doAssert readFile(liveBlob) == liveBefore, "live blobs must survive"
  doAssert checkVault(incRepo, incCfg).problems.len == 0
  echo "PASS: gc removes orphan blobs and nothing else"


# --- vault in its own repository ---
block vaultRepoResolution:
  ## The vault need not live in the repository you are standing in. That is the
  ## point: a public dotfiles repo archives ciphertext forever, and moving the
  ## vault into a private one is worth more than any feature.
  let contentRepo = setupTestRepo()
  let vaultRepo = setupTestRepo()

  # Explicit flag wins over everything.
  doAssert resolveVaultRepo(vaultRepo) == vaultRepo.absolutePath

  # Env is next.
  delEnv("NIMVAULT_VAULT_REPO")
  putEnv("NIMVAULT_VAULT_REPO", vaultRepo)
  doAssert resolveVaultRepo() == vaultRepo.absolutePath
  delEnv("NIMVAULT_VAULT_REPO")

  # A pointer file in the content repo names the vault repo.
  writeFile(contentRepo / PointerFile, "# where the vault lives\n" & vaultRepo & "\n")
  doAssert readPointer(contentRepo) == vaultRepo

  # A missing directory is refused rather than silently created.
  var raised = false
  try:
    discard resolveVaultRepo(vaultRepo / "nope")
  except CatchableError:
    raised = true
  doAssert raised, "a vault repo that does not exist must be refused"

  removeDir(contentRepo)
  removeDir(vaultRepo)
  echo "PASS: vault repository resolves from flag, env and pointer"

block vaultInSeparateRepoRoundTrips:
  ## The blobs live in one repository and the plaintext somewhere else
  ## entirely, which is exactly the private-vault layout.
  let vaultRepo = setupTestRepo()
  let contentDir = createTempDir("nimvault_content_", "_dir")
  let secret = contentDir / "api_key.txt"
  writeFile(secret, "separate-repo-secret")

  let sepCfg = GpgConfig(recipient: keyId)
  add(vaultRepo, secret, sepCfg)
  seal(vaultRepo, sepCfg)

  # Blobs are in the vault repo, and nothing was written beside the plaintext.
  doAssert dirExists(vaultRepo / ".vault")
  doAssert not dirExists(contentDir / ".vault")
  doAssert checkVault(vaultRepo, sepCfg).problems.len == 0

  doAssert get(vaultRepo, secret, sepCfg, allowUnsigned = true) ==
           "separate-repo-secret"
  removeFile(secret)
  unseal(vaultRepo, sepCfg, allowUnsigned = true)
  doAssert readFile(secret) == "separate-repo-secret",
    "unseal must restore to the original path, not into the vault repo"

  removeDir(vaultRepo)
  removeDir(contentDir)
  echo "PASS: a vault in its own repository round-trips"

block ambiguousRootIsRefused:
  ## `root = repo` with a separated vault would resolve every relative path
  ## against the wrong tree, so it is refused rather than guessed. Needs a real
  ## content repository to stand in, or there is no ambiguity to detect.
  let vaultRepo = setupTestRepo()
  let contentRepo = setupTestRepo()
  let prev = getCurrentDir()
  setCurrentDir(contentRepo)
  doAssert gitRoot().len > 0, "content repo should be a git repo"

  var raised = false
  try:
    warnIfRootIsAmbiguous(vaultRepo, "repo")
  except CatchableError:
    raised = true
  doAssert raised, "a set root with the vault elsewhere must be refused"

  # Unset root is never ambiguous, and neither is a vault in this same repo.
  warnIfRootIsAmbiguous(vaultRepo, "")
  warnIfRootIsAmbiguous(gitRoot(), "repo")

  setCurrentDir(prev)
  removeDir(vaultRepo)
  removeDir(contentRepo)
  echo "PASS: an ambiguous root is refused, not guessed"


block emptyVaultDropsItsDataKeys:
  ## Removing the last entry must not leave a key able to open blobs that no
  ## longer have entries. seal returned early on an empty vault and skipped
  ## the pruning that handles exactly this.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let only = d / "only.txt"
  writeFile(only, "the only secret")
  add(r, only, c)
  seal(r, c)
  # A key file as a version before the records carried the keys left it.
  let onlyId = loadManifest(r, cfg = c)[0].id
  let gid = groupId(recipientsFor(c, storePath(c, only, r)))
  saveDeksGrouped(r, c, loadDeks(r, c), {onlyId: gid}.toTable,
                  {gid: recipientsFor(c, storePath(c, only, r))}.toTable)
  doAssert keyFiles(r, c).len > 0, "the fixture should hold a key file"

  remove(r, only, c)
  seal(r, c)
  doAssert keyFiles(r, c).len == 0,
    "an empty vault must not keep data keys"
  removeDir(r)
  echo "PASS: emptying the vault drops its data keys"

# --- nimvault-sz5s / nimvault-k2la / nimvault-1i3n / nimvault-uw5m ---

block addDoesNotForceFullReseal:
  ## Incremental seal is the reason a one-file edit is a one-file diff.
  ## add/rm/mv used to drop the seal-key header, so the next seal rewrote
  ## every blob. A two-file vault that then gains a third file must keep
  ## the first two blobs byte-identical.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  let b = d / "b.txt"
  let extra = d / "c.txt"
  writeFile(a, "aaa")
  writeFile(b, "bbb")
  add(r, a, c)
  add(r, b, c)
  seal(r, c)
  var before: seq[(string, string, string)] = @[]
  for e in loadManifest(r):
    before.add((e.id, e.path, readFile(vaultDir(r) / &"{e.id}.gpg")))
  doAssert before.len == 2

  writeFile(extra, "ccc")
  add(r, extra, c)
  seal(r, c)

  for (id, path, blob) in before:
    doAssert readFile(vaultDir(r) / &"{id}.gpg") == blob,
      &"untouched {path} was re-encrypted after add (nimvault-sz5s)"
  let meta = loadManifestMeta(r, cfg = c)
  doAssert meta.sealKey == sealKey(c),
    "add must preserve the recorded seal key"
  removeDir(r)
  echo "PASS: add does not force a full reseal"

block addWritesV6DataKeyWithoutASecondSeal:
  ## Once the seal-key is preserved, incremental seal will skip a file
  ## whose contentHash already matches. add itself must therefore write
  ## the data key, or the new entry stays v5 forever and rotate cannot
  ## rewrap it.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  let extra = d / "new.txt"
  writeFile(a, "already-sealed")
  add(r, a, c)
  seal(r, c)
  doAssert loadDeks(r, c).len == 1

  writeFile(extra, "brand-new")
  add(r, extra, c)
  let deks = loadDeks(r, c)
  var extraId = ""
  for e in loadManifest(r):
    if resolvePath(c, e.path) == extra:
      extraId = e.id
  doAssert extraId.len > 0
  doAssert deks.hasKey(extraId),
    "add must write a v6 data key before the next seal (nimvault-k2la)"
  doAssert deks.len == 2
  removeDir(r)
  echo "PASS: add writes a v6 data key"

block rmAndMvPreserveSealKey:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  let b = d / "b.txt"
  writeFile(a, "aaa")
  writeFile(b, "bbb")
  add(r, a, c)
  add(r, b, c)
  seal(r, c)
  let key = loadManifestMeta(r, cfg = c).sealKey
  doAssert key.len > 0

  remove(r, b, c)
  doAssert loadManifestMeta(r, cfg = c).sealKey == key,
    "rm must preserve the seal key"
  move(r, a, d / "a-moved.txt", c)
  doAssert loadManifestMeta(r, cfg = c).sealKey == key,
    "mv must preserve the seal key"
  removeDir(r)
  echo "PASS: rm and mv preserve the seal key"

block vaultDirHoldsNoPlaintextSidecars:
  ## After a successful seal/status/get the vault directory must not
  ## contain a leftover plaintext manifest, key file, or status decrypt.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  writeFile(a, "sidecar-secret")
  add(r, a, c)
  seal(r, c)
  discard statusReport(r, c)
  discard get(r, a, c, allowUnsigned = true)
  for kind, path in walkDir(vaultDir(r)):
    if kind != pcFile: continue
    let name = path.extractFilename
    doAssert ".plain" notin name, "leftover plaintext: " & name
    doAssert not name.startsWith(".status-tmp"), "leftover status decrypt: " & name
    doAssert not name.startsWith(".manifest"), "leftover manifest sidecar: " & name
  removeDir(r)
  echo "PASS: .vault holds no plaintext sidecars"

block getLeavesNoPredictableTmp:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  writeFile(a, "tmp-secret")
  add(r, a, c)
  seal(r, c)
  discard get(r, a, c, allowUnsigned = true)
  let pid = $getCurrentProcessId()
  for kind, path in walkDir(getTempDir()):
    if kind != pcFile: continue
    let name = path.extractFilename
    doAssert not name.startsWith("nimvault-get-" & pid),
      "get left a predictable tmp file: " & name
    doAssert not name.startsWith("nimvault-dek-" & pid),
      "decryptWithDek left a predictable identity file: " & name
  removeDir(r)
  echo "PASS: get leaves no predictable tmp files"

block addDirRefusesSymlinkEscape:
  ## A symlink inside the named tree must not pull a file from outside it.
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let outside = createTempDir("nimvault_outside_", "_dir")
  let secret = outside / "outside.txt"
  writeFile(secret, "should-not-be-vaulted")
  let tree = createTempDir("nimvault_tree_", "_dir")
  writeFile(tree / "inside.txt", "ok")
  createSymlink(secret, tree / "escape.txt")

  var raised = false
  try:
    addDir(r, tree, c)
  except CatchableError:
    raised = true
  doAssert raised, "addDir must refuse a symlink escape (nimvault-uw5m)"
  doAssert loadManifest(r).len == 0, "a refused addDir must write no entries"
  removeDir(tree)
  removeDir(outside)
  removeDir(r)
  echo "PASS: addDir refuses a symlink that leaves the tree"

block privateWorkDirIsOwnerOnly:
  let dir = privateWorkDir()
  let perms = getFilePermissions(dir)
  doAssert fpUserRead in perms and fpUserWrite in perms and fpUserExec in perms
  doAssert fpGroupRead notin perms and fpOthersRead notin perms,
    "privateWorkDir must be 0700 (nimvault-1i3n)"
  removeDir(dir)
  echo "PASS: privateWorkDir is owner-only"

block getPreservesTrailingNewline:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "pw.txt"
  writeFile(a, "pass\n")
  add(r, a, c)
  doAssert get(r, a, c, allowUnsigned = true) == "pass\n",
    "get must return the secret byte for byte"
  removeDir(r)
  echo "PASS: get preserves a trailing newline"

block rmDropsDataKeyWithoutSeal:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  let b = d / "b.txt"
  writeFile(a, "aaa")
  writeFile(b, "bbb")
  add(r, a, c)
  add(r, b, c)
  seal(r, c)
  var bId = ""
  for e in loadManifest(r):
    if resolvePath(c, e.path) == b: bId = e.id
  remove(r, b, c)
  doAssert not loadDeks(r, c).hasKey(bId),
    "rm must drop the data key without waiting for seal"
  removeDir(r)
  echo "PASS: rm drops the data key"

block checkRefusesMissingKeyFiles:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  writeFile(a, "aaa")
  add(r, a, c)
  seal(r, c)
  doAssert checkVault(r, c).problems.len == 0
  for p in keyFiles(r, c):
    removeFile(p)
  if hasSplitEntries(r):
    doAssert checkVault(r, c).problems.len == 0,
      "split entry records carry the data keys; keys.* is optional"
    echo "PASS: check accepts split records without keys.*"
  else:
    let broken = checkVault(r, c)
    doAssert broken.problems.len >= 1, "check must notice missing key files"
    doAssert "data-key" in broken.problems[0]
    echo "PASS: check refuses a vault whose key files are gone"
  removeDir(r)

block whoListsWrapRecipients:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  writeFile(d / "mine.txt", "only")
  writeFile(d / "shared.txt", "both")
  add(r, d / "mine.txt", c)
  add(r, d / "shared.txt", c)
  # who is a query of the current wrap rules, so they can be set after add.
  var q = c
  q.wraps = @["**/mine.txt:LAPTOP", "**:LAPTOP,TERRA"]
  let report = whoReport(r, q)
  doAssert "mine.txt" in report
  doAssert "LAPTOP" in report
  doAssert "TERRA" in report
  doAssert "**/mine.txt" in report
  let parsed = parseJson(whoJson(r, q))
  doAssert parsed["ok"].getBool
  doAssert parsed["entries"].len == 2
  removeDir(r)
  echo "PASS: who lists wrap recipients"

block lockRemovesInSyncPlaintext:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let d = r / "secrets"
  createDir(d)
  let a = d / "a.txt"
  writeFile(a, "lock-me")
  add(r, a, c)
  seal(r, c)
  lockPlaintext(r, c)
  doAssert not fileExists(a), "lock must remove in-sync plaintext"
  unseal(r, c, allowUnsigned = true)
  doAssert readFile(a) == "lock-me"
  writeFile(a, "edited")
  var raised = false
  try:
    lockPlaintext(r, c)
  except CatchableError:
    raised = true
  doAssert raised, "lock must refuse a modified file"
  doAssert fileExists(a)
  removeDir(r)
  echo "PASS: lock removes in-sync plaintext and refuses edits"

block initWritesConfig:
  let r = setupTestRepo()
  initVault(r, keyId)
  doAssert fileExists(r / ".vault" / "config")
  doAssert keyId in readFile(r / ".vault" / "config")
  var raised = false
  try:
    initVault(r, keyId)
  except CatchableError:
    raised = true
  doAssert raised, "second init must refuse"
  removeDir(r)
  echo "PASS: init writes config once"

block hookInstallsCheckAndScan:
  let r = setupTestRepo()
  # A developer's global core.hooksPath must not decide this test.
  discard execCmdEx("git config core.hooksPath .git/hooks", workingDir = r)
  installHooks(r)
  doAssert fileExists(r / ".git" / "hooks" / "pre-push")
  doAssert "nimvault check" in readFile(r / ".git" / "hooks" / "pre-push")
  doAssert "nimvault scan" in readFile(r / ".git" / "hooks" / "pre-commit")
  var raised = false
  try:
    installHooks(r)
  except CatchableError:
    raised = true
  doAssert raised, "hook must not overwrite"
  doAssert installedHooksInactive(r) == ""
  removeDir(r)
  echo "PASS: hook install writes check and scan hooks"

block hookRefusesWhenHooksPathRedirects:
  ## A global core.hooksPath means git never runs .git/hooks. Installing there
  ## and printing "installed" would leave the vault unguarded on push.
  let r = setupTestRepo()
  let elsewhere = createTempDir("nimvault_hooks_", "_test")
  discard execCmdEx("git config core.hooksPath " & elsewhere.quoteShell,
                    workingDir = r)
  var raised = false
  try:
    installHooks(r)
  except CatchableError as e:
    raised = true
    doAssert "core.hooksPath" in e.msg, e.msg
  doAssert raised, "hook must refuse a redirected hooks directory"
  doAssert not fileExists(r / ".git" / "hooks" / "pre-push"),
    "nothing may be written when the hooks would not run"
  # Pointing hooksPath back at .git/hooks makes them run, so install works.
  discard execCmdEx("git config core.hooksPath .git/hooks", workingDir = r)
  installHooks(r)
  doAssert installedHooksInactive(r) == ""
  # Redirect again: the installed hooks are now reported inactive.
  discard execCmdEx("git config core.hooksPath " & elsewhere.quoteShell,
                    workingDir = r)
  doAssert installedHooksInactive(r) == elsewhere
  removeDir(r)
  removeDir(elsewhere)
  echo "PASS: hook install refuses a redirected hooks directory"

block twoAddsMergeWithoutManifestClash:
  ## Two machines that add different files must not depend on a single
  ## encrypted manifest merging. Copy only the new per-entry record and
  ## blob from B into A; A must then see both entries.
  let a = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let da = a / "secrets"
  createDir(da)
  writeFile(da / "one.txt", "alpha")
  add(a, da / "one.txt", c)

  let b = setupTestRepo()
  copyDir(a / ".vault", b / ".vault")
  let db = b / "secrets"
  createDir(db)
  writeFile(db / "two.txt", "beta")
  add(b, db / "two.txt", c)

  var bId = ""
  for e in loadManifest(b, cfg = c):
    if e.path.endsWith("two.txt"):
      bId = e.id
  doAssert bId.len > 0
  doAssert hasSplitEntries(b), "add must write a per-entry record"
  createDir(entryDir(a))
  let srcE = findEntryFile(b, c, bId)
  doAssert srcE.len > 0 and fileExists(srcE)
  copyFile(srcE, entryFile(a, c, bId))
  let srcBlob = findBlob(b, c, bId)
  copyFile(srcBlob, blobPath(a, c, bId))

  let merged = loadManifest(a, cfg = c)
  doAssert merged.len == 2, "split records must union across a copy: " & $merged.len
  var sawTwo = false
  for e in merged:
    if e.id == bId: sawTwo = true
  doAssert sawTwo
  doAssert checkVault(a, c).problems.len == 0
  # The record still names B's path; the blob and DEK travelled with it.
  doAssert get(a, db / "two.txt", c, allowUnsigned = true) == "beta"
  removeDir(a)
  removeDir(b)
  echo "PASS: two adds merge without rewriting a shared manifest"

block twoAddsDoNotRewriteSharedRecord:
  ## A adds one and commits. Two clones each add a different file.
  ## The shared e/<one-id> bytes must stay the base ciphertext, or git
  ## merge conflicts on that stem (encryption is not deterministic).
  let a = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let da = a / "secrets"
  createDir(da)
  writeFile(da / "one.txt", "alpha")
  add(a, da / "one.txt", c)
  var oneId = ""
  for e in loadManifest(a, cfg = c):
    if e.path.endsWith("one.txt"):
      oneId = e.id
  doAssert oneId.len > 0
  let onePath = findEntryFile(a, c, oneId)
  doAssert onePath.len > 0
  let oneBytes = readFile(onePath)
  gitCommit(a, "one")

  let b = createTempDir("nimvault_repo_", "_clone")
  let (cloneOut, cloneCode) = execCmdEx(&"git clone -- {a.quoteShell} {b.quoteShell}")
  doAssert cloneCode == 0, cloneOut
  createDir(b / "secrets")
  writeFile(b / "secrets" / "two.txt", "beta")
  add(b, b / "secrets" / "two.txt", c)
  let bOne = findEntryFile(b, c, oneId)
  doAssert bOne.len > 0
  doAssert readFile(bOne) == oneBytes, "add two must not rewrite e/<one-id>"

  writeFile(a / "secrets" / "three.txt", "gamma")
  add(a, a / "secrets" / "three.txt", c)
  doAssert readFile(findEntryFile(a, c, oneId)) == oneBytes,
    "add three must not rewrite e/<one-id>"
  gitCommit(a, "three")
  gitCommit(b, "two")

  let (fetchOut, fetchCode) = execCmdEx("git fetch -- origin", workingDir = b)
  doAssert fetchCode == 0, fetchOut
  let (brOut, _) = execCmdEx("git rev-parse --abbrev-ref HEAD", workingDir = a)
  let br = brOut.strip()
  let (mergeOut, mergeCode) = execCmdEx(&"git merge --no-edit origin/{br}",
    workingDir = b)
  let unmerged = execCmdEx("git diff --name-only --diff-filter=U",
    workingDir = b)[0]
  doAssert ("e/" & oneId) notin unmerged,
    "git merge must not conflict on e/<one-id>:\n" & mergeOut & "\n" & unmerged
  # A keys.* rewrite can still clash; the record stem must not.
  if mergeCode != 0:
    doAssert ("e/" & oneId) notin mergeOut, mergeOut
  else:
    let merged = loadManifest(b, cfg = c)
    doAssert merged.len == 3, "union after merge: " & $merged.len
  removeDir(a)
  removeDir(b)
  echo "PASS: two adds leave e/<one-id> untouched so git merge does not clash"

block addDirRejectsEmpty:
  let r = setupTestRepo()
  let c = GpgConfig(recipient: keyId)
  let empty = createTempDir("nimvault_empty_", "_dir")
  var raised = false
  try:
    addDir(r, empty, c)
  except CatchableError as e:
    raised = true
    doAssert "empty" in e.msg.toLowerAscii
  doAssert raised
  doAssert loadManifest(r).len == 0
  removeDir(empty)
  removeDir(r)
  echo "PASS: addDir rejects an empty directory"

removeDir(incRepo)

block publicKeyWriterSealsWithoutASecretKey:
  ## A runner that holds only recipient public keys must append an entry
  ## without decrypting what is already sealed. A reader does not trust that
  ## fragment until rotate --adopt. Signed records stay signed.
  let ownerHome = getEnv("GNUPGHOME")
  let ownerKey = keyId
  var personaHome = ""
  var pubHome = ""
  var r = ""
  nvNonInteractive = false
  try:
    personaHome = setupTestGpgHome()
    let personaKey = getTestKeyId()
    let personaPub = personaHome / "persona.pub"
    let (expOut, expCode) = execCmdEx(
      &"gpg --batch --yes --export --armor -o {personaPub.quoteShell} {personaKey}")
    doAssert expCode == 0, expOut

    putEnv("GNUPGHOME", ownerHome)
    let ownerPub = ownerHome / "owner.pub"
    let (ownOut, ownCode) = execCmdEx(
      &"gpg --batch --yes --export --armor -o {ownerPub.quoteShell} {ownerKey}")
    doAssert ownCode == 0, ownOut

    pubHome = createTempDir("nimvault_pub_", "_gpg")
    setFilePermissions(pubHome, {fpUserRead, fpUserWrite, fpUserExec})
    putEnv("GNUPGHOME", pubHome)
    let (imp1, imp1Code) = execCmdEx(&"gpg --batch --import {ownerPub.quoteShell}")
    doAssert imp1Code == 0, imp1
    let (imp2, imp2Code) = execCmdEx(&"gpg --batch --import {personaPub.quoteShell}")
    doAssert imp2Code == 0, imp2
    doAssert not gpgSecretKeyPresent(), "public home must not hold a secret key"

    r = setupTestRepo()
    var c = GpgConfig(recipient: ownerKey, root: r)
    c.wraps = @[
      &"personas/mosswell/**:{personaKey},{ownerKey}",
      &"**:{ownerKey}",
    ]

    putEnv("GNUPGHOME", ownerHome)
    createDir(r / "secrets")
    let old = r / "secrets" / "old.txt"
    writeFile(old, "old-secret")
    add(r, old, c)
    seal(r, c)
    var oldId = ""
    for e in loadManifest(r, cfg = c):
      if e.path.endsWith("old.txt"):
        oldId = e.id
    doAssert oldId.len > 0
    let oldRec = readFile(findEntryFile(r, c, oldId))
    let oldBlob = readFile(findBlob(r, c, oldId))
    let oldManifest = readFile(findManifest(r, c))
    var keysBefore = ""
    for path in keyFiles(r, c):
      keysBefore.add(readFile(path))

    putEnv("GNUPGHOME", pubHome)
    createDir(r / "personas" / "mosswell")
    let note = r / "personas" / "mosswell" / "note.txt"
    writeFile(note, "private-stance")
    add(r, note, c)
    seal(r, c)

    doAssert readFile(findEntryFile(r, c, oldId)) == oldRec,
      "public-key add must not rewrite an existing record"
    doAssert readFile(findBlob(r, c, oldId)) == oldBlob,
      "public-key add must not rewrite an existing blob"
    doAssert readFile(findManifest(r, c)) == oldManifest,
      "public-key add must not rewrite the manifest"
    var keysAfter = ""
    for path in keyFiles(r, c):
      keysAfter.add(readFile(path))
    doAssert keysAfter == keysBefore, "public-key add must not rewrite key files"

    let indexText = readFile(r / ".vault" / "blob-index")
    doAssert "note.txt" notin indexText
    doAssert "personas" notin indexText
    doAssert "private-stance" notin indexText

    var noteId = ""
    var appendPath = ""
    for kind, path in walkDir(r / ".vault" / "a"):
      if kind != pcFile: continue
      let name = path.extractFilename
      if name.endsWith(".gpg"):
        noteId = name.rsplit('.', maxsplit = 1)[0]
        appendPath = path
    doAssert noteId.len == 16
    doAssert not readFile(appendPath).startsWith("# vault")
    doAssert findEntryFile(r, c, noteId).len == 0
    doAssert noteId in indexText

    # The writer cannot read the entry back.
    var denied = false
    try:
      discard get(r, note, c, allowUnsigned = false)
    except NimvaultError as e:
      denied = true
      doAssert e.code == 3, e.msg
    doAssert denied, "a public-key writer must not decrypt"

    let ruled = whoReport(r, c, @[note])
    doAssert "personas/mosswell/**" in ruled
    doAssert personaKey in ruled
    doAssert ownerKey in ruled
    doAssert parseJson(whoJson(r, c, @[note]))["entries"][0]["rule"].getStr ==
             "personas/mosswell/**"

    # Keyless tamper report: added, changed, missing, and a previous digest list.
    # The blob-index path is explicit. A missing secret key alone must not pass.
    var pub = c
    pub.publicOnly = true
    let implicit = checkVault(r, c)
    doAssert implicit.problems.len > 0, $implicit.problems
    doAssert "no decrypt key" in implicit.problems.join("\n"), $implicit.problems
    var ck = checkVault(r, pub)
    doAssert ck.keyless
    doAssert ck.problems.len == 0, $ck.problems
    let dig = r / "digests.txt"
    writeDigestFile(dig, vaultCipherDigests(r))
    doAssert checkVault(r, pub, dig).problems.len == 0

    # The digest list is the keyless anchor. Drop the blob-index and replace
    # a signed record with bytes that will not decrypt: check reports the
    # ciphertext change and does not open the record.
    let indexPath = r / ".vault" / "blob-index"
    let indexSaved = readFile(indexPath)
    removeFile(indexPath)
    # The snapshot has to describe the tree under test. blob-index was in
    # the previous one, and removing it is itself a digest change.
    writeDigestFile(dig, vaultCipherDigests(r))
    doAssert checkVault(r, pub, dig).problems.len == 0
    let recPath = findEntryFile(r, c, oldId)
    let recSaved = readFile(recPath)
    writeFile(recPath, "not-a-gpg-message")
    let listed = checkVault(r, pub, dig)
    doAssert listed.keyless
    doAssert "decrypt" notin listed.problems.join("\n")
    doAssert listed.digestChanged.len > 0
    writeFile(recPath, recSaved)
    writeFile(indexPath, indexSaved)
    writeDigestFile(dig, vaultCipherDigests(r))

    let blob = findBlob(r, c, noteId)
    let good = readFile(blob)
    writeFile(blob, good & "x")
    ck = checkVault(r, pub, dig)
    doAssert noteId in ck.changed
    doAssert ck.digestChanged.len > 0
    let cj = parseJson(checkJson(ck))
    doAssert cj["ok"].getBool == false
    doAssert cj["anchor"].getStr == "blob-index"
    writeFile(blob, good)

    removeFile(blob)
    ck = checkVault(r, pub)
    doAssert noteId in ck.missing
    writeFile(blob, good)

    let stray = r / ".vault" / "0123456789abcdef.gpg"
    writeFile(stray, "planted")
    ck = checkVault(r, pub)
    doAssert "0123456789abcdef" in ck.added
    removeFile(stray)
    doAssert checkVault(r, pub).problems.len == 0

    # A keyed reader does not trust the unsigned fragment until rotate --adopt.
    # A signed record with no signature is still refused.
    putEnv("GNUPGHOME", ownerHome)
    var blocked = false
    try:
      discard get(r, note, c, allowUnsigned = false)
    except CatchableError as e:
      blocked = true
      doAssert "not signed" in e.msg or "unsigned" in e.msg, e.msg
    doAssert blocked, "a keyed get must skip an unadopted fragment"
    doAssert checkVault(r, c).problems.len > 0
    let whoText = whoReport(r, c)
    doAssert "personas/mosswell/**" in whoText
    doAssert parseJson(statusJson(r, c))["ok"].getBool
    doAssert parseJson(checkJson(checkVault(r, c)))["manifest"].hasKey("added")

    let plant = entryDir(r) / (noteId & ".gpg")
    copyFile(appendPath, plant)
    var unsignedRefused = false
    try:
      discard loadManifest(r, verifySig = true, cfg = c)
    except CatchableError as e:
      unsignedRefused = true
      doAssert "missing signature" in e.msg, e.msg
    doAssert unsignedRefused, "an unsigned file in e/ must still be refused"
    removeFile(plant)
    doAssert loadManifest(r, verifySig = true, cfg = c).len == 1

    # Adoption re-encrypts the record to the wrap recipients, so the persona
    # public key has to be on this keyring. The append itself was sealed from
    # the public-only home, which is the only place that key was imported.
    let (impOwn, impOwnCode) = execCmdEx(
      &"gpg --batch --import {personaPub.quoteShell}")
    doAssert impOwnCode == 0, impOwn
    rotate(r, c, adopt = true)
    doAssert get(r, note, c, allowUnsigned = false) == "private-stance"
    doAssert loadManifest(r, verifySig = true, cfg = c).len >= 2
    doAssert parseJson(doctorJson(r, c))["ok"].getBool

    putEnv("GNUPGHOME", personaHome)
    # The adopted record is signed by the owner. gpg will not verify that
    # signature in a home that only holds the persona secret key.
    let (impSigner, impSignerCode) = execCmdEx(
      &"gpg --batch --import {ownerPub.quoteShell}")
    doAssert impSignerCode == 0, impSigner
    doAssert get(r, note, c, allowUnsigned = false) == "private-stance"

    # A rule that seals to nobody writes nothing.
    putEnv("GNUPGHOME", ownerHome)
    var bad = c
    bad.wraps = @["personas/mosswell/**:"]
    let nope = r / "personas" / "mosswell" / "nope.txt"
    writeFile(nope, "should-not-seal")
    var blobsBefore = 0
    for kind, path in walkDir(r / ".vault"):
      if kind == pcFile and (path.endsWith(".gpg") or path.endsWith(".age")):
        blobsBefore.inc
    var emptyRule = false
    try:
      add(r, nope, bad)
    except CatchableError as e:
      emptyRule = true
      doAssert "no recipient" in e.msg
    doAssert emptyRule
    var blobsAfter = 0
    for kind, path in walkDir(r / ".vault"):
      if kind == pcFile and (path.endsWith(".gpg") or path.endsWith(".age")):
        blobsAfter.inc
    doAssert blobsAfter == blobsBefore, "a nobody-rule must not write ciphertext"

    discard execCmdEx(&"gpg --batch --yes --delete-keys {personaKey}")
    echo "PASS: public-key writer seals without a secret key"
  finally:
    nvNonInteractive = false
    putEnv("GNUPGHOME", ownerHome)
    if r.len > 0 and dirExists(r):
      removeDir(r)
    if personaHome.len > 0 and dirExists(personaHome):
      removeDir(personaHome)
    if pubHome.len > 0 and dirExists(pubHome):
      removeDir(pubHome)

block noninteractiveRefusesPinentry:
  ## A locked secret key must fail fast, not wait on pinentry.
  let ownerHome = getEnv("GNUPGHOME")
  var home = ""
  var r = ""
  nvNonInteractive = false
  try:
    home = createTempDir("nimvault_locked_", "_gpg")
    setFilePermissions(home, {fpUserRead, fpUserWrite, fpUserExec})
    putEnv("GNUPGHOME", home)
    let script = home / "keygen.txt"
    writeFile(script, """
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: Locked Key
Name-Email: locked@nimvault.local
Expire-Date: 0
Passphrase: hunter2
%commit
""")
    let (genOut, genCode) = execDeadline("gpg", [
      "--batch", "--pinentry-mode", "loopback", "--gen-key", script], 30_000)
    doAssert genCode == 0, genOut
    let (listOut, listCode) = execCmdEx(
      "gpg --list-secret-keys --keyid-format long --with-colons locked@nimvault.local")
    doAssert listCode == 0, listOut
    var kid = ""
    for line in listOut.splitLines:
      if line.startsWith("sec:"):
        let parts = line.split(':')
        if parts.len > 4:
          kid = parts[4]
    doAssert kid.len > 0, listOut

    r = setupTestRepo()
    let secret = r / "secret.txt"
    writeFile(secret, "needs-a-passphrase")
    let c = GpgConfig(recipient: kid, root: r)
    nvNonInteractive = true
    var raised = false
    var code = 0
    try:
      add(r, secret, c)
    except NimvaultError as e:
      raised = true
      code = e.code
      doAssert "gpg encrypt failed" in e.msg or "signing failed" in e.msg.toLowerAscii or
               "pinentry" in e.msg.toLowerAscii, e.msg
    doAssert raised, "noninteractive add must not prompt"
    doAssert code == 3, "expected exit 3, got " & $code
    echo "PASS: noninteractive mode refuses pinentry"
  finally:
    nvNonInteractive = false
    putEnv("GNUPGHOME", ownerHome)
    if r.len > 0 and dirExists(r):
      removeDir(r)
    if home.len > 0 and dirExists(home):
      removeDir(home)

# Cleanup
removeDir(repo)
removeDir(gpgHome)
delEnv("GNUPGHOME")
echo "All integration tests passed."
