## Tests for replacing the key that signs a vault with a log.
##
## The procedure is the section "Rotate a signer" of
## docs/orgmode/howto/vault-log.org. Each step calls the proc behind its
## command, under the config read back from `.vault/config` after the edit the
## step asks for.
##
## A machine is a GNUPGHOME. A checkout is a directory named by
## NIMVAULT_STATE_DIR: it keeps the writer id and the checkpoints that
## checkout verified, so a second directory stands in for a second checkout
## and an empty one for a new clone.

import std/[os, osproc, strutils, strformat, tempfiles, algorithm]
import nimvault/[gpg, manifest, commands, crypto, tlog, vaultlog]
from nimvault/age import sshVerify

# These win over the config file, and every step here edits that file.
for name in ["NIMVAULT_GPG_RECIPIENT", "NIMVAULT_BACKEND",
             "NIMVAULT_AGE_IDENTITY", "NIMVAULT_PUBLIC_ONLY"]:
  delEnv(name)

# --- keys ---

type TestKey = tuple[fpr: string, ids: seq[string]]
  ## The fingerprint of the primary key, which is how gpg names a signer, and
  ## the key ids of the primary key and its subkey.

proc gpgHome(tag: string): string =
  ## An empty GNUPGHOME. gpg-agent puts its sockets in it and a socket path
  ## has a length limit, so the name is short.
  result = createTempDir("nvs_", "_" & tag)
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})

proc gpgIn(home, args: string): string =
  ## What gpg prints for `args` with the keyring in `home`.
  let (output, code) = execCmdEx(
    "gpg --homedir " & home.quoteShell & " --batch " & args)
  doAssert code == 0, &"gpg {args} gave {code}:\n{output}"
  output

proc genKey(home, email: string): TestKey =
  let script = home / "keygen.txt"
  writeFile(script, &"""
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: NimVault Signer
Name-Email: {email}
Expire-Date: 0
%commit
""")
  discard gpgIn(home, "--gen-key " & script.quoteShell)
  let listing = gpgIn(home, "--with-colons --fingerprint --list-keys " & email)
  for line in listing.splitLines:
    let fields = line.split(':')
    if fields.len < 10:
      continue
    case fields[0]
    of "pub", "sub":
      result.ids.add(fields[4])
    of "fpr":
      if result.fpr.len == 0:
        result.fpr = fields[9]
    else:
      discard
  doAssert result.fpr.len >= 40 and result.ids.len == 2, listing

proc copyKey(src, dest: string, key: TestKey, secret: bool) =
  ## Put `key` from the keyring in `src` into the one in `dest`, with or
  ## without its secret part.
  let file = dest / "copied.key"
  let command = if secret: "--export-secret-keys" else: "--export"
  discard gpgIn(src, &"--yes -o {file.quoteShell} {command} {key.fpr}")
  discard gpgIn(dest, "--import " & file.quoteShell)
  removeFile(file)

# The old key signs a vault first and then leaves it. One keyring holds both
# secret keys, and one holds the new key alone.
let bothHome = gpgHome("both")
let oldKey = genKey(bothHome, "old@nimvault.local")
let newKey = genKey(bothHome, "new@nimvault.local")
let newHome = gpgHome("new")
copyKey(bothHome, newHome, newKey, secret = true)
let newHomeKeys = gpgIn(newHome, "--with-colons --list-keys")
doAssert newKey.fpr in newHomeKeys and oldKey.fpr notin newHomeKeys, newHomeKeys

# Name the new key first while both keys count. Gpg signs with the first
# key whose secret part the machine holds.
let
  oldSettings = &"recipient = {oldKey.fpr}\n"
  bothSettings = &"recipient = {newKey.fpr}\n" &
                 &"wrap = **:{newKey.fpr},{oldKey.fpr}\n"
  newSettings = &"recipient = {newKey.fpr}\n"

# --- vaults and checkouts ---

type
  Entry = tuple[path, value: string]
  Vault = tuple[repo: string, entries: seq[Entry]]
    ## `value` is what `get` has to return for `path`.

proc newState(): string =
  createTempDir("nimvault_signer_", "_state")

proc useCheckout(home, state: string) =
  ## Go on as the checkout that remembers `state`, on the machine whose
  ## keyring is `home`.
  putEnv("GNUPGHOME", home)
  putEnv("NIMVAULT_STATE_DIR", state)

proc configure(repo, settings: string): GpgConfig =
  ## Edit `.vault/config` and read it back, as the next command does.
  createDir(vaultDir(repo))
  writeFile(vaultDir(repo) / "config", "root = repo\n" & settings)
  initGpgConfig("", repo)

proc filesToLog(repo: string): int =
  ## Count the encrypted files and signatures in this fixture independently
  ## of the log reader. Git's attributes file keeps the signed bytes intact.
  let dir = vaultDir(repo)
  doAssert "* -text" in readFile(dir / ".gitattributes").splitLines()
  for path in walkDirRec(dir):
    let rel = relativePath(path, dir)
    if rel notin ["config", "blob-index", ".gitattributes"] and
       not rel.startsWith("log/"):
      inc result

proc newVault(settings: string): Vault =
  ## A sealed vault of two entries with a log, written by the checkout in use.
  result.repo = createTempDir("nimvault_repo_", "_signer")
  let (output, code) = execCmdEx("git init -q", workingDir = result.repo)
  doAssert code == 0, output
  let cfg = configure(result.repo, settings)
  createDir(result.repo / "secrets")
  for name in ["a.txt", "b.txt"]:
    let path = result.repo / "secrets" / name
    let value = "value of " & name
    writeFile(path, value)
    add(result.repo, path, cfg)
    result.entries.add((path: path, value: value))
  seal(result.repo, cfg)
  let signed = logInit(result.repo, cfg)
  doAssert signed == filesToLog(result.repo), &"log init signed {signed} file(s)"

proc edit(v: var Vault, i: int, value: string) =
  ## Change the plaintext of entry `i`. A seal puts it into the vault.
  writeFile(v.entries[i].path, value)
  v.entries[i].value = value

proc writerIdsOf(repo: string): seq[string] =
  for kind, path in walkDir(logDir(repo)):
    if kind == pcDir and isWriterId(path.extractFilename):
      result.add(path.extractFilename)
  result.sort()

proc checkpointOf(path: string): tuple[cp: Checkpoint, sigs: seq[NoteSig],
                                       text: string] =
  ## The checkpoint, the signature lines and the signed text of the note at
  ## `path`.
  let note = parseNote(readFile(path))
  doAssert note.ok, path & " is not a signed note"
  let parsed = parseCheckpoint(note.text)
  doAssert parsed.ok, path & " holds no checkpoint"
  (parsed.cp, note.sigs, note.text)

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

proc bytesUnder(dir: string): seq[string] =
  ## The digest and the path of every file under `dir`, but for what git keeps
  ## for itself.
  for path in walkDirRec(dir):
    let rel = relativePath(path, dir)
    if not rel.startsWith(".git/"):
      result.add(sha256sum(path) & " " & rel)
  result.sort()

# --- who signed what ---

proc recordFiles(repo: string, cfg: GpgConfig): seq[string] =
  ## The signed record of each entry.
  for kind, path in walkDir(entryDir(repo)):
    if kind == pcFile and path.endsWith(cfg.blobExt):
      result.add(path)
  result.sort()

proc signedFiles(repo: string, cfg: GpgConfig): seq[string] =
  ## Every file whose signature `rotate` and `seal` verify: the records and
  ## the manifest, which names the settings they were written under.
  recordFiles(repo, cfg) & @[manifestPath(repo, cfg)]

proc sealedBy(home, path: string): tuple[signers, readers: seq[string]] =
  ## The primary keys that signed the ciphertext at `path` and the ids of the
  ## keys it is encrypted to, as gpg reports them with the keyring in `home`.
  # Keep diagnostics and status on stderr. Only plaintext goes to stdout.
  let status = gpgIn(home, "--yes --quiet --status-fd 2 -d -o - -- " &
                           path.quoteShell & " >/dev/null")
  result.signers = validSigners(status)
  for line in status.splitLines:
    let fields = line.splitWhitespace()
    if fields.len > 2 and fields[0] == "[GNUPG:]" and fields[1] == "ENC_TO":
      result.readers.add(fields[2])

proc checkpointSigners(home, repo, writer: string): seq[string] =
  ## The primary key behind each signature line of a log's checkpoint, as gpg
  ## reports it with the keyring in `home`.
  let (_, sigs, text) = checkpointOf(logDir(repo) / writer / CheckpointName)
  let work = createTempDir("nimvault_signer_", "_note")
  let textPath = work / "text"
  let sigPath = work / "text.sig"
  writeFile(textPath, text)
  for s in sigs:
    writeFile(sigPath, s.sig)
    let status = gpgIn(home, "--status-fd 1 --verify " & sigPath.quoteShell &
                             " " & textPath.quoteShell & " 2>/dev/null")
    result.add(validSigners(status))
  removeDir(work)

proc assertSigned(repo: string, cfg: GpgConfig, home: string, key: TestKey,
                  label: string) =
  ## `key` and no other signed every record and the manifest, and the keyring
  ## in `home` is enough to see it.
  for path in signedFiles(repo, cfg):
    let signers = sealedBy(home, path).signers
    doAssert signers == @[key.fpr], &"{label}: {path} is signed by " & $signers

proc assertReadBy(repo: string, cfg: GpgConfig, key: TestKey, label: string) =
  ## Every record and the manifest are encrypted to `key` and no other.
  for path in signedFiles(repo, cfg):
    let readers = sealedBy(bothHome, path).readers
    doAssert readers.len == 1 and readers[0] in key.ids,
      &"{label}: {path} is encrypted to " & $readers

# --- how a checkout fares ---

proc assertWorks(v: Vault, cfg: GpgConfig, label: string) =
  ## The checkout in use reads every value, and neither the records nor the
  ## log disagree with a file.
  for e in v.entries:
    let got = get(v.repo, e.path, cfg)
    doAssert got == e.value, &"{label}: {e.path} reads {got}"
  let ck = checkVault(v.repo, cfg)
  doAssert ck.problems.len == 0, label & ": " & $ck.problems
  doAssert ck.checked == v.entries.len and ck.unopened == 0,
    &"{label}: {ck.checked} checked, {ck.unopened} not opened"
  let d = drift(v.repo, cfg)
  doAssert clean(d), label & ": " & $d

proc acceptSettings(repo: string, cfg: GpgConfig) =
  ## A change to the keys needs a decision even with the old checkpoint pinned.
  let got = refusal(proc() = discard loadVaultLog(repo, cfg))
  let changed = ".vault/config is not what this checkout last verified"
  doAssert got.code == 2 and changed in got.msg, got.msg
  logRepin(repo, cfg)

proc restartLog(repo: string, cfg: GpgConfig) =
  ## Keep both keys until every checkpoint is signed with a key that stays.
  let before = loadVaultLog(repo, cfg)
  let mine = localWriter(repo, create = false)
  let signed = logInit(repo, cfg, reset = true)
  doAssert signed == filesToLog(repo), &"the reset signed {signed} file(s)"
  doAssert writerIdsOf(repo) == @[mine], $writerIdsOf(repo)
  let fresh = loadVaultLog(repo, cfg)
  doAssert isId(fresh.epoch) and fresh.epoch != before.epoch, fresh.epoch
  doAssert fresh.clock == 1 and fresh.gap == 0, $fresh.clock
  doAssert clean(logDrift(fresh, diskState(repo)))

proc refusedUntilRepin(v: Vault, cfg: GpgConfig, label: string) =
  ## The checkout in use remembers logs the reset replaced. It refuses the
  ## vault with exit code 2, says how to accept the change, and works once
  ## `log repin` has run.
  let repo = v.repo
  let path = v.entries[0].path
  let viaGet = refusal(proc() = discard get(repo, path, cfg))
  let changed = ".vault/config is not what this checkout last verified"
  doAssert viaGet.code == 2 and changed in viaGet.msg,
    &"{label}: get gave {viaGet.code} {viaGet.msg}"
  doAssert "`nimvault log repin` accepts" in viaGet.msg,
    label & ": " & viaGet.msg
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 2 and changed in viaSeal.msg,
    &"{label}: seal gave {viaSeal.code} {viaSeal.msg}"
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 1 and ck.problems[0].startsWith(changed),
    label & ": " & $ck.problems
  logRepin(repo, cfg)
  assertWorks(v, cfg, label & " after log repin")

# --- signer = gpg ---

block theStepsReplaceAGpgSigner:
  let here = newState()
  let other = newState()
  let clone = newState()
  useCheckout(bothHome, here)
  var v = newVault(oldSettings)
  let repo = v.repo
  let mine = localWriter(repo, create = false)

  # A second checkout writes as well, so the vault holds a log that this one
  # does not sign.
  useCheckout(bothHome, other)
  let oldCfg = configure(repo, oldSettings)
  edit(v, 1, "changed in the other checkout")
  seal(repo, oldCfg)
  let theirs = localWriter(repo, create = false)
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs]), $writerIdsOf(repo)
  assertSigned(repo, oldCfg, bothHome, oldKey, "before the steps")
  for writer in [mine, theirs]:
    let signers = checkpointSigners(bothHome, repo, writer)
    doAssert signers == @[oldKey.fpr], &"log {writer} is signed by " & $signers

  # Accept the reviewed settings before rotating with both keys.
  useCheckout(bothHome, here)
  let bothCfg = configure(repo, bothSettings)
  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  assertSigned(repo, bothCfg, bothHome, newKey, "step 1")
  let mineThen = checkpointSigners(bothHome, repo, mine)
  doAssert mineThen == @[newKey.fpr], "this log is signed by " & $mineThen
  let theirsThen = checkpointSigners(bothHome, repo, theirs)
  doAssert theirsThen == @[oldKey.fpr],
    "rotate leaves the log of another writer alone, signed by " & $theirsThen

  # The checkpoint of the other writer still needs the old key.
  restartLog(repo, bothCfg)
  doAssert not dirExists(logDir(repo) / theirs),
    "the reset left the directory " & logDir(repo) / theirs
  let newCfg = configure(repo, newSettings)
  acceptSettings(repo, newCfg)
  rotate(repo, newCfg)
  assertSigned(repo, newCfg, bothHome, newKey, "after retiring the old key")
  assertReadBy(repo, newCfg, newKey, "after retiring the old key")
  assertWorks(v, newCfg, "the checkout that ran the steps")

  # A new clone on a machine that has never seen the old key.
  useCheckout(newHome, clone)
  let writerThere = localWriter(repo, create = false)
  doAssert writerThere == "", "a new clone writes as " & writerThere
  assertSigned(repo, newCfg, newHome, newKey, "a new clone")
  let mineNow = checkpointSigners(newHome, repo, mine)
  doAssert mineNow == @[newKey.fpr], "the new log is signed by " & $mineNow
  assertWorks(v, newCfg, "a new clone")

  for dir in [repo, here, other, clone]:
    removeDir(dir)
  echo "PASS: the documented steps replace a gpg signer"

block otherCheckoutsRefuseTheResetUntilRepin:
  let here = newState()
  let reader = newState()
  let other = newState()
  useCheckout(bothHome, here)
  var v = newVault(oldSettings)
  let repo = v.repo
  let mine = localWriter(repo, create = false)
  let oldCfg = configure(repo, oldSettings)

  # One checkout has read the log this one wrote. The other has a log too.
  useCheckout(bothHome, reader)
  assertWorks(v, oldCfg, "a checkout that reads")
  useCheckout(bothHome, other)
  edit(v, 0, "changed in the other checkout")
  seal(repo, oldCfg)
  let theirs = localWriter(repo, create = false)
  assertWorks(v, oldCfg, "a checkout that writes")

  # A full seal also rewraps the records when the recipients change.
  useCheckout(bothHome, here)
  let bothCfg = configure(repo, bothSettings)
  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  restartLog(repo, bothCfg)
  let newCfg = configure(repo, newSettings)
  acceptSettings(repo, newCfg)
  seal(repo, newCfg)
  assertSigned(repo, newCfg, newHome, newKey, "a full seal")
  assertReadBy(repo, newCfg, newKey, "a full seal")
  doAssert writerIdsOf(repo) == @[mine], $writerIdsOf(repo)

  useCheckout(bothHome, reader)
  refusedUntilRepin(v, newCfg, "a checkout that reads")
  useCheckout(bothHome, other)
  refusedUntilRepin(v, newCfg, "a checkout that writes")

  # The other writer goes on under its own id, and the new key signs for it.
  edit(v, 1, "changed after the reset")
  seal(repo, newCfg)
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs]), $writerIdsOf(repo)
  let signers = checkpointSigners(newHome, repo, theirs)
  doAssert signers == @[newKey.fpr], "its log is signed by " & $signers
  useCheckout(bothHome, here)
  assertWorks(v, newCfg, "the checkout that ran the steps")

  for dir in [repo, here, reader, other]:
    removeDir(dir)
  echo "PASS: a checkout that remembers the old log refuses the new one until log repin"

block droppingTheOldKeyFirstIsRefused:
  let here = newState()
  useCheckout(bothHome, here)
  let v = newVault(oldSettings)
  let repo = v.repo

  # The message as the document quotes it, for each record.
  var quoted: seq[string] = @[]
  for path in recordFiles(repo, configure(repo, oldSettings)):
    quoted.add(&"FATAL: signature verification failed for {path}: signed by " &
               &"{oldKey.fpr}, which is not a key this vault is configured for.\n" &
               "  Signers are the recipient and the wrap-rule recipients in " &
               ".vault/config.")
  doAssert quoted.len == v.entries.len, $quoted.len

  # Changing the settings cannot silently invalidate the old signature.
  let newCfg = configure(repo, newSettings)
  let before = bytesUnder(here)
  let blocked = refusal(proc() = rotate(repo, newCfg))
  doAssert blocked.code == 2 and ".vault/config is not what this checkout" in blocked.msg,
    blocked.msg
  let refused = refusal(proc() = logRepin(repo, newCfg))
  doAssert refused.code == 2 and "no signature line is from a signer" in refused.msg,
    refused.msg
  doAssert bytesUnder(here) == before

  # Give the test a valid new checkpoint over the old records. Their
  # signatures still have to pass the separate record check.
  doAssert logInit(repo, newCfg, reset = true) == filesToLog(repo)
  let files = bytesUnder(repo)
  let remembered = bytesUnder(here)
  let viaRotate = refusal(proc() = rotate(repo, newCfg))
  doAssert viaRotate.code > 0, "rotate took a record the old key signed"
  doAssert viaRotate.msg in quoted, viaRotate.msg
  let viaSeal = refusal(proc() = seal(repo, newCfg))
  doAssert viaSeal.code > 0, "seal took a record the old key signed"
  doAssert viaSeal.msg in quoted, viaSeal.msg
  let filesAfter = bytesUnder(repo)
  doAssert filesAfter == files, "a refused command left " & $filesAfter
  let rememberedAfter = bytesUnder(here)
  doAssert rememberedAfter == remembered,
    "a refused command left the checkout with " & $rememberedAfter

  # With the old key first, it signs again and nothing is gained.
  let oldFirst = configure(repo, &"recipient = {oldKey.fpr}\n" &
                                &"wrap = **:{oldKey.fpr},{newKey.fpr}\n")
  acceptSettings(repo, oldFirst)
  rotate(repo, oldFirst)
  discard configure(repo, newSettings)
  doAssert logInit(repo, newCfg, reset = true) == filesToLog(repo)
  let viaOldFirst = refusal(proc() = rotate(repo, newCfg))
  doAssert viaOldFirst.code > 0, "the first key in the config signs"
  doAssert viaOldFirst.msg in quoted, viaOldFirst.msg

  # The documented order goes through on the same vault.
  let bothCfg = configure(repo, bothSettings)
  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  restartLog(repo, bothCfg)
  discard configure(repo, newSettings)
  acceptSettings(repo, newCfg)
  rotate(repo, newCfg)
  assertWorks(v, newCfg, "the documented order")

  removeDir(repo)
  removeDir(here)
  echo "PASS: dropping the old key first is refused and changes nothing"

block aNewCloneRefusesALogTheOldKeySigned:
  let here = newState()
  let other = newState()
  useCheckout(bothHome, here)
  var v = newVault(oldSettings)
  let repo = v.repo
  useCheckout(bothHome, other)
  edit(v, 1, "changed in the other checkout")
  seal(repo, configure(repo, oldSettings))
  let theirs = localWriter(repo, create = false)

  # Forgetting the old key too soon leaves a checkpoint that no longer
  # verifies. Even the checkout that remembers it stops at the settings.
  useCheckout(bothHome, here)
  let bothCfg = configure(repo, bothSettings)
  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  assertWorks(v, bothCfg, "both keys still count")
  let newCfg = configure(repo, newSettings)
  let blocked = refusal(proc() = rotate(repo, newCfg))
  doAssert blocked.code == 2 and ".vault/config is not what this checkout" in blocked.msg,
    blocked.msg

  # A new clone does check it. Whether its keyring knows the old key makes no
  # difference: the config does not name that key.
  let expected = &"FATAL: signature verification failed for vault log {theirs}:\n" &
                 "  no signature line is from a signer in .vault/config"
  let viaPinned = refusal(proc() = logRepin(repo, newCfg))
  doAssert viaPinned.code == 2 and viaPinned.msg == expected, viaPinned.msg
  let path = v.entries[0].path
  for home in [bothHome, newHome]:
    let clone = newState()
    useCheckout(home, clone)
    let viaLoad = refusal(proc() = discard loadVaultLog(repo, newCfg))
    doAssert viaLoad.code == 2, &"loading the log gave {viaLoad.code}"
    doAssert viaLoad.msg == expected, viaLoad.msg
    # The refusal is not remembered as a log that verified.
    let viaGet = refusal(proc() = discard get(repo, path, newCfg))
    doAssert viaGet.code == 2 and viaGet.msg == expected, viaGet.msg
    let viaRotate = refusal(proc() = rotate(repo, newCfg))
    doAssert viaRotate.code == 2 and viaRotate.msg == expected, viaRotate.msg
    let viaRepin = refusal(proc() = logRepin(repo, newCfg))
    doAssert viaRepin.code == 2 and viaRepin.msg == expected,
      "log repin takes only a log that verifies: " & viaRepin.msg
    let ck = checkVault(repo, newCfg)
    doAssert ck.problems.len == 1 and
      &"signature verification failed for vault log {theirs}" in ck.problems[0],
      $ck.problems
    let viaCheck = refusal(proc() = discard check(repo, newCfg))
    doAssert viaCheck.code == 2, &"check gave {viaCheck.code} {viaCheck.msg}"
    removeDir(clone)

  # A log that stopped verifying does not stop the reset, on a new clone
  # either.
  let clone = newState()
  useCheckout(newHome, clone)
  let signed = logInit(repo, newCfg, reset = true)
  doAssert signed == filesToLog(repo), &"the reset signed {signed} file(s)"
  doAssert writerIdsOf(repo) == @[localWriter(repo, create = false)],
    $writerIdsOf(repo)
  rotate(repo, newCfg)
  assertWorks(v, newCfg, "a new clone that ran the reset")

  for dir in [repo, here, other, clone]:
    removeDir(dir)
  echo "PASS: a new clone refuses a checkpoint the old key signed"

proc refusalKeepsFiles(repo, state: string, cfg: GpgConfig, writer: string,
                       code: int, reason: string) =
  let files = bytesUnder(repo)
  let pins = bytesUnder(state)
  let got = refusal(proc() = discard logEndorse(repo, cfg, writer))
  doAssert got.code == code and reason in got.msg, &"{got.code}: {got.msg}"
  doAssert bytesUnder(repo) == files, reason
  doAssert bytesUnder(state) == pins, reason

proc exceptCheckpoint(repo, writer: string): seq[string] =
  let path = relativePath(logDir(repo) / writer / CheckpointName, repo)
  for line in bytesUnder(repo):
    if not line.endsWith(" " & path):
      result.add(line)

block endorseAGpgCheckpoint:
  let here = newState()
  let retired = newState()
  let clone = newState()
  let stayHome = gpgHome("keep")
  copyKey(bothHome, stayHome, newKey, secret = true)
  copyKey(bothHome, stayHome, oldKey, secret = false)
  let goneHome = gpgHome("left")
  copyKey(bothHome, goneHome, oldKey, secret = true)
  copyKey(bothHome, goneHome, newKey, secret = false)
  useCheckout(goneHome, retired)
  var v = newVault(bothSettings)
  let repo = v.repo
  let theirs = localWriter(repo, create = false)
  let dir = logDir(repo) / theirs
  let cp = dir / CheckpointName
  let original = readFile(cp)
  let saved = checkpointOf(cp)
  doAssert checkpointSigners(bothHome, repo, theirs) == @[oldKey.fpr]

  useCheckout(stayHome, here)
  let cfg = configure(repo, bothSettings)
  doAssert localWriter(repo, create = false).len == 0
  edit(v, 0, "changed on the machine that stays")
  seal(repo, cfg)
  rotate(repo, cfg)
  let mine = localWriter(repo, create = false)
  let before = loadVaultLog(repo, cfg)
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs])
  doAssert checkpointSigners(bothHome, repo, mine) == @[newKey.fpr]
  doAssert readFile(cp) == original

  refusalKeepsFiles(repo, here, cfg, "../bad", 1, "usage:")
  refusalKeepsFiles(repo, here, cfg, "0000000000000000", 2, "no checkpoint")
  var public = cfg
  public.publicOnly = true
  refusalKeepsFiles(repo, here, public, theirs, 3, "requires a signing key")
  var digest = cfg
  digest.signer = "none"
  refusalKeepsFiles(repo, here, digest, theirs, 1, "digest cannot endorse")
  let dropped = configure(repo, newSettings)
  refusalKeepsFiles(repo, here, dropped, theirs, 2, "wrap changed")
  discard configure(repo, bothSettings)

  # A pin authenticates the old root but says nothing about a new
  # signature line. A different allowed key's label is insufficient.
  let first = saved.sigs[0]
  var wrong = first
  wrong.keyId = sha256Raw(saved.cp.origin, "\n", "\xff", "nimvault/gpg",
                          "\n", newKey.fpr)[0 ..< 4]
  writeFile(cp, noteText(saved.text, [wrong]))
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "different signing key")
  var bad = first
  bad.sig = "bad signature"
  writeFile(cp, noteText(saved.text, [first, bad]))
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "signature verification failed")
  writeFile(cp, noteText(saved.text, [first, first, first, first]))
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "no room")
  var full = @[first]
  for i in 1 ..< MaxNoteSigs:
    full.add(NoteSig(name: "witness" & $i, keyId: first.keyId, sig: "other"))
  writeFile(cp, noteText(saved.text, full))
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "no room")
  writeFile(cp, original)
  let tail = dir / "tail"
  let oldTail = readFile(tail)
  writeFile(tail, oldTail & "unsigned\n")
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "unsigned trailing leaves")
  writeFile(tail, oldTail)
  let record = recordFiles(repo, cfg)[0]
  let data = readFile(record)
  writeFile(record, data & "changed")
  refusalKeepsFiles(repo, here, cfg, theirs, 2, "files differ")
  writeFile(record, data)

  let others = exceptCheckpoint(repo, theirs)
  let pins = bytesUnder(here)
  doAssert logEndorse(repo, cfg, theirs)
  let signed = readFile(cp)
  doAssert signed.startsWith(original) and signed != original
  doAssert checkpointOf(cp).text == saved.text
  doAssert checkpointSigners(bothHome, repo, theirs) == @[oldKey.fpr, newKey.fpr]
  doAssert not logEndorse(repo, cfg, theirs)
  doAssert readFile(cp) == signed
  doAssert exceptCheckpoint(repo, theirs) == others
  doAssert bytesUnder(here) == pins

  let newCfg = configure(repo, newSettings)
  acceptSettings(repo, newCfg)
  rotate(repo, newCfg)
  assertWorks(v, newCfg, "endorsing writer")
  useCheckout(newHome, clone)
  let after = loadVaultLog(repo, newCfg)
  doAssert after.epoch == before.epoch and after.gap == 0
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs])
  doAssert readFile(cp) == signed
  doAssert readFile(tail) == oldTail
  assertWorks(v, newCfg, "new checkout without the old public key")
  for path in [repo, here, retired, clone, stayHome, goneHome]:
    removeDir(path)
  echo "PASS: a new gpg signer preserves a retired writer's checkpoint and leaves"

# --- signer = ssh ---

const SshIdentity = "nimvault-signer-test"

proc have(bin: string): bool = findExe(bin).len > 0

proc genSshKey(path: string): string =
  ## A new key pair at `path`. Returns its line for an allowed_signers file.
  let (output, code) = execCmdEx("ssh-keygen -q -t ed25519 -N '' -C " &
                                 SshIdentity & " -f " & path.quoteShell)
  doAssert code == 0, &"ssh-keygen failed:\n{output}"
  SshIdentity & " " & readFile(path & ".pub").strip() & "\n"

proc sshProblem(cfg: GpgConfig, path: string): string =
  ## Why the detached signature beside `path` does not verify. Empty when it
  ## does.
  refusal(proc() = sshVerify(cfg, path)).msg

proc endorseAnSshCheckpoint(base, label: string) =
  let keys = createTempDir("nimvault_signer_", "_ssh_endorse")
  let oldLine = genSshKey(keys / "old")
  let newLine = genSshKey(keys / "new")
  discard genSshKey(keys / "unlisted")
  let allowed = keys / "allowed_signers"
  proc settings(key: string): string =
    base & "signer = ssh\nsign_key = " & keys / key & "\n" &
      "allowed_signers = " & allowed & "\nsigner_identity = " & SshIdentity & "\n"

  let here = newState()
  let gone = newState()
  let clone = newState()
  useCheckout(newHome, gone)
  writeFile(allowed, oldLine)
  var v = newVault(settings("old"))
  let repo = v.repo
  let theirs = localWriter(repo, create = false)
  let cp = logDir(repo) / theirs / CheckpointName
  let old = checkpointOf(cp)
  let witness = NoteSig(name: "witness.example", keyId: old.sigs[0].keyId,
                        sig: "another signature")
  writeFile(cp, noteText(old.text, [witness, old.sigs[0]]))

  useCheckout(newHome, here)
  writeFile(allowed, oldLine & newLine)
  let cfg = configure(repo, settings("new"))
  logRepin(repo, cfg)
  edit(v, 0, "written on the current machine")
  seal(repo, cfg)
  rotate(repo, cfg)
  let mine = localWriter(repo, create = false)
  doAssert mine != theirs
  let before = exceptCheckpoint(repo, theirs)
  let pins = bytesUnder(here)
  var unlisted = cfg
  unlisted.signKey = keys / "unlisted"
  refusalKeepsFiles(repo, here, unlisted, theirs, 2, "signature verification failed")
  doAssert logEndorse(repo, cfg, theirs)
  let fresh = checkpointOf(cp)
  doAssert fresh.text == old.text and fresh.sigs.len == 2
  doAssert fresh.sigs[0] == witness
  doAssert fresh.sigs[1].name == old.sigs[0].name
  doAssert fresh.sigs[1].keyId == old.sigs[0].keyId
  doAssert fresh.sigs[1].sig != old.sigs[0].sig
  let signed = readFile(cp)
  doAssert not logEndorse(repo, cfg, theirs)
  doAssert readFile(cp) == signed
  doAssert exceptCheckpoint(repo, theirs) == before
  doAssert bytesUnder(here) == pins

  writeFile(allowed, newLine)
  let finalCfg = configure(repo, settings("new"))
  acceptSettings(repo, finalCfg)
  rotate(repo, finalCfg)
  useCheckout(newHome, clone)
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs])
  doAssert readFile(cp) == signed
  assertWorks(v, finalCfg, label & " with a retired ssh writer")
  for path in [repo, here, gone, clone, keys]:
    removeDir(path)
  echo "PASS: an ssh endorsement keeps the history and witness of a ", label

proc stepsReplaceAnSshSigner(base, label: string) =
  ## The steps as the document gives them for `signer = ssh`. `base` holds the
  ## config lines of the backend, which stay as they are. The keyring in
  ## `newHome` opens a gpg vault, and an age vault has no use for one.
  let keys = createTempDir("nimvault_signer_", "_ssh")
  let oldLine = genSshKey(keys / "old")
  let newLine = genSshKey(keys / "new")
  let allowed = keys / "allowed_signers"
  let newOnly = keys / "new_only"
  writeFile(newOnly, newLine)

  proc settings(key: string): string =
    ## The config that signs with `key`.
    base & "signer = ssh\n" &
      "sign_key = " & keys / key & "\n" &
      "allowed_signers = " & allowed & "\n" &
      "signer_identity = " & SshIdentity & "\n"

  let here = newState()
  let other = newState()
  let clone = newState()
  writeFile(allowed, oldLine)
  useCheckout(newHome, here)
  var v = newVault(settings("old"))
  let repo = v.repo
  let mine = localWriter(repo, create = false)
  useCheckout(newHome, other)
  edit(v, 1, "changed in the other checkout")
  seal(repo, configure(repo, settings("old")))
  let theirs = localWriter(repo, create = false)
  doAssert writerIdsOf(repo) == sorted(@[mine, theirs]), $writerIdsOf(repo)

  # Sign with the new key while both public keys still count.
  writeFile(allowed, oldLine & newLine)
  useCheckout(newHome, here)
  let bothCfg = configure(repo, settings("new"))
  var strictCfg = bothCfg
  strictCfg.allowedSigners = newOnly
  for path in signedFiles(repo, bothCfg):
    doAssert "signature verification failed" in sshProblem(strictCfg, path),
      &"{label}: the old key did not sign {path}"

  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  for path in signedFiles(repo, bothCfg):
    let problem = sshProblem(strictCfg, path)
    doAssert problem.len == 0, &"{label}: after rotation: {problem}"

  # Model an early removal of the old public key. Both the pinned
  # checkout and a fresh clone must stop.
  writeFile(allowed, newLine)
  let blocked = refusal(proc() = rotate(repo, bothCfg))
  doAssert blocked.code == 2 and "allowed_signers changed" in blocked.msg,
    blocked.msg
  let newCfg = configure(repo, settings("new"))
  useCheckout(newHome, clone)
  let early = refusal(proc() = discard loadVaultLog(repo, newCfg))
  doAssert early.code == 2, &"{label}: loading the log gave {early.code}"
  doAssert early.msg.startsWith("FATAL: signature verification failed for " &
                                "vault log " & theirs & ":\n"), early.msg

  # Restore both public keys to check the old log before replacing it.
  useCheckout(newHome, here)
  writeFile(allowed, oldLine & newLine)
  restartLog(repo, bothCfg)
  writeFile(allowed, newLine)
  removeFile(keys / "old")
  acceptSettings(repo, newCfg)
  rotate(repo, newCfg)
  doAssert writerIdsOf(repo) == @[mine], label & ": " & $writerIdsOf(repo)
  assertWorks(v, newCfg, label & ": the checkout that ran the steps")

  useCheckout(newHome, clone)
  assertWorks(v, newCfg, label & ": a new clone")
  for path in signedFiles(repo, newCfg):
    let problem = sshProblem(newCfg, path)
    doAssert problem.len == 0, &"{label}: a new clone: {problem}"
  useCheckout(newHome, other)
  refusedUntilRepin(v, newCfg, label & ": the other checkout")

  for dir in [repo, here, other, clone, keys]:
    removeDir(dir)

block theStepsReplaceTheSshSignerOfAGpgVault:
  if not have("ssh-keygen"):
    echo "SKIP: an ssh signer on a gpg vault (ssh-keygen not installed)"
    break theStepsReplaceTheSshSignerOfAGpgVault
  stepsReplaceAnSshSigner(newSettings, "gpg vault")
  endorseAnSshCheckpoint(newSettings, "gpg vault")
  echo "PASS: the documented steps replace the ssh signer of a gpg vault"

block theStepsReplaceTheSshSignerOfAnAgeVault:
  let keygenBin = if have("age-keygen"): "age-keygen" else: "rage-keygen"
  if not (have("age") or have("rage")) or not have("ssh-keygen") or
     not have(keygenBin):
    echo "SKIP: an ssh signer on an age vault (age, age-keygen or ssh-keygen not installed)"
    break theStepsReplaceTheSshSignerOfAnAgeVault
  let work = createTempDir("nimvault_signer_", "_age")
  let identity = work / "id.txt"
  let (output, code) = execCmdEx(&"{keygenBin} -o {identity.quoteShell}")
  doAssert code == 0, &"{keygenBin} failed:\n{output}"
  var recipient = ""
  for line in readFile(identity).splitLines:
    if line.startsWith("# public key: "):
      recipient = line.split(": ")[1].strip()
  doAssert recipient.startsWith("age1"), &"no recipient in {identity}"
  stepsReplaceAnSshSigner("backend = age\n" &
                          "recipient = " & recipient & "\n" &
                          "identity = " & identity & "\n", "age vault")
  endorseAnSshCheckpoint("backend = age\nrecipient = " & recipient & "\n" &
                         "identity = " & identity & "\n", "age vault")
  removeDir(work)
  echo "PASS: the documented steps replace the ssh signer of an age vault"

# --- a machine that leaves ---

block theStepsRetireAMachine:
  ## The case the document calls typical: each machine holds one secret key,
  ## the config names both, and the machine that leaves was the last to seal.
  ## The machine that stays never has the old secret key. Both keys already
  ## count, so it can rotate under the existing settings.
  let stayHome = gpgHome("stay")
  copyKey(bothHome, stayHome, newKey, secret = true)
  copyKey(bothHome, stayHome, oldKey, secret = false)
  let goneHome = gpgHome("gone")
  copyKey(bothHome, goneHome, oldKey, secret = true)
  copyKey(bothHome, goneHome, newKey, secret = false)
  let here = newState()
  let gone = newState()
  let clone = newState()

  useCheckout(stayHome, here)
  var v = newVault(bothSettings)
  let repo = v.repo
  let mine = localWriter(repo, create = false)
  let bothCfg = configure(repo, bothSettings)

  useCheckout(goneHome, gone)
  edit(v, 1, "changed on the machine that leaves")
  seal(repo, bothCfg)
  let theirs = localWriter(repo, create = false)
  let signers = checkpointSigners(bothHome, repo, theirs)
  doAssert signers == @[oldKey.fpr], "its log is signed by " & $signers
  var sealers: seq[string] = @[]
  for path in signedFiles(repo, bothCfg):
    sealers.add(sealedBy(bothHome, path).signers)
  doAssert oldKey.fpr in sealers, "the files are signed by " & $sealers

  # The first rotation signs with the only secret key on this machine.
  useCheckout(stayHome, here)
  let first = refusal(proc() = rotate(repo, bothCfg))
  doAssert first.code == 0, "first rotation: " & first.msg
  restartLog(repo, bothCfg)
  let newCfg = configure(repo, newSettings)
  acceptSettings(repo, newCfg)
  let last = refusal(proc() = rotate(repo, newCfg))
  doAssert last.code == 0, "final rotation: " & last.msg
  assertReadBy(repo, newCfg, newKey, "final rotation")
  assertSigned(repo, newCfg, newHome, newKey, "after retiring a machine")
  doAssert writerIdsOf(repo) == @[mine], $writerIdsOf(repo)
  assertWorks(v, newCfg, "the machine that stays")

  useCheckout(newHome, clone)
  assertSigned(repo, newCfg, newHome, newKey, "a new clone")
  assertWorks(v, newCfg, "a new clone")

  for dir in [repo, here, gone, clone, stayHome, goneHome]:
    removeDir(dir)
  echo "PASS: the documented steps retire a machine and its key"

block theStepsLeaveAWrapGroupToItsMachine:
  ## This machine cannot open the record of a `wrap` group and does not write
  ## it again. The group's machine rewraps that record.
  let groupHome = gpgHome("grp")
  let groupKey = genKey(groupHome, "group@nimvault.local")
  copyKey(groupHome, bothHome, groupKey, secret = false)
  copyKey(bothHome, groupHome, oldKey, secret = false)
  copyKey(bothHome, groupHome, newKey, secret = false)
  # The first rule that matches a path decides, so this one precedes the
  # general rule while both keys count.
  let groupRule = &"wrap = secrets/b.txt:{groupKey.fpr}\n"
  let here = newState()
  let there = newState()

  useCheckout(bothHome, here)
  let v = newVault(groupRule & oldSettings)
  let repo = v.repo
  let mine = localWriter(repo, create = false)

  # Rotate here and on the group's machine.
  let bothCfg = configure(repo, groupRule & bothSettings)
  acceptSettings(repo, bothCfg)
  rotate(repo, bothCfg)
  useCheckout(groupHome, there)
  rotate(repo, bothCfg)
  let opened = loadManifest(repo, cfg = bothCfg)
  doAssert opened.len == 1 and opened[0].path == "secrets/b.txt", $opened
  let sealed = sealedBy(groupHome, entryFile(repo, bothCfg, opened[0].id))
  doAssert sealed.signers == @[groupKey.fpr],
    "the record of the group is signed by " & $sealed.signers
  doAssert sealed.readers.len == 1 and sealed.readers[0] in groupKey.ids,
    "the record of the group is encrypted to " & $sealed.readers

  # The group machine has rewrapped the record only it can open.
  useCheckout(bothHome, here)
  restartLog(repo, bothCfg)
  let newCfg = configure(repo, groupRule & newSettings)
  acceptSettings(repo, newCfg)
  let last = refusal(proc() = rotate(repo, newCfg))
  doAssert last.code == 0, "final rotation: " & last.msg
  doAssert clean(logDrift(loadVaultLog(repo, newCfg), diskState(repo)))
  doAssert writerIdsOf(repo) == @[mine], $writerIdsOf(repo)

  # Each machine reads the entry that is meant for it.
  let ours = get(repo, v.entries[0].path, newCfg)
  doAssert ours == v.entries[0].value, ours
  let ck = checkVault(repo, newCfg)
  doAssert ck.problems.len == 0, $ck.problems
  doAssert ck.checked == 1 and ck.unopened == 1,
    &"{ck.checked} checked, {ck.unopened} not opened"
  useCheckout(groupHome, there)
  logRepin(repo, newCfg)
  let theirs = get(repo, v.entries[1].path, newCfg)
  doAssert theirs == v.entries[1].value, theirs

  for dir in [repo, here, there, groupHome]:
    removeDir(dir)
  echo "PASS: the documented steps leave a wrap group to its machine"

# Cleanup
removeDir(newHome)
removeDir(bothHome)
delEnv("NIMVAULT_STATE_DIR")
delEnv("GNUPGHOME")
echo "All signer rotation tests passed."
