## `unseal` with `keep_edits`: a file on disk is written over only when a seal
## stored what it says. Every vault and key here is a throwaway one.

import std/[os, osproc, streams, strutils, strformat, tempfiles]
import nimvault/[gpg, manifest, commands, crypto]

const nimExe = getCurrentCompilerExe()
const srcRoot = currentSourcePath().parentDir.parentDir

let gpgHome = createTempDir("nimvault_keep_", "_gpg")
setFilePermissions(gpgHome, {fpUserRead, fpUserWrite, fpUserExec})
putEnv("GNUPGHOME", gpgHome)

proc must(command: string, dir = ""): string =
  let (outp, code) = execCmdEx(command, workingDir = dir)
  doAssert code == 0, command & "\n" & outp
  outp

writeFile(gpgHome / "keygen.txt", """
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: Keep Edits Fixture
Name-Email: keep@nimvault.test
Expire-Date: 0
%commit
""")
discard must("gpg --batch --gen-key " & (gpgHome / "keygen.txt").quoteShell)
var keyId = ""
for line in must("gpg --batch --with-colons --list-keys").splitLines:
  if line.startsWith("pub:") and keyId.len == 0:
    keyId = line.split(':')[4]
doAssert keyId.len > 0

proc commit(repo, message: string) =
  discard must("git add -A .vault", repo)
  discard must("git -c commit.gpgsign=false commit -q --allow-empty -m " &
               message.quoteShell, repo)

proc newVault(settings = "", history = true): tuple[repo: string, cfg: GpgConfig] =
  ## A vault with one file, `plain/login`, sealed as "first" and as "second".
  ## With `history` git has a commit of each.
  result.repo = expandFilename(createTempDir("nimvault_keep_", "_vault"))
  let repo = result.repo
  if history:
    discard must("git init -q -b main", repo)
    discard must("git config user.name Fixture", repo)
    discard must("git config user.email keep@nimvault.test", repo)
  createDir(repo / "plain")
  ensureVaultDir(repo)
  writeFile(vaultDir(repo) / "config",
            &"recipient = {keyId}\nroot = repo\n{settings}")
  result.cfg = initGpgConfig("", repo)
  let login = repo / "plain" / "login"
  writeFile(login, "first")
  add(repo, login, result.cfg)
  if history: commit(repo, "first")
  writeFile(login, "second")
  seal(repo, result.cfg)
  if history: commit(repo, "second")

proc cli(dir: string, args: seq[string]): tuple[outp: string, code: int] =
  var exe {.global.} = ""
  if exe.len == 0:
    exe = createTempDir("nimvault_keep_", "_bin") / "nimvault"
    discard must(nimExe.quoteShell & " c --hints:off --verbosity:0 -p:" &
      (srcRoot / "src").quoteShell & " -o:" & exe.quoteShell & " " &
      (srcRoot / "src" / "nimvault.nim").quoteShell)
  let p = startProcess(exe, workingDir = dir, args = args,
                       options = {poStdErrToStdOut})
  result.outp = p.outputStream.readAll()
  result.code = p.waitForExit()
  p.close()

block sealedCopyWinsWithoutTheSetting:
  let (repo, cfg) = newVault()
  doAssert not cfg.keepEdits
  let login = repo / "plain" / "login"
  writeFile(login, "an edit")
  let kept = unseal(repo, cfg)
  doAssert kept.len == 0, $kept
  doAssert readFile(login) == "second"
  echo "PASS: without keep_edits the sealed copy goes over an edit"

block editStays:
  let (repo, cfg) = newVault("keep_edits = yes\n")
  doAssert cfg.keepEdits
  let login = repo / "plain" / "login"
  let other = repo / "plain" / "other"
  writeFile(other, "other")
  add(repo, other, cfg)
  removeFile(other)
  for only in [newSeq[string](), @[login], @[repo / "plain"]]:
    writeFile(login, "an edit")
    let kept = unseal(repo, cfg, only = only)
    doAssert kept == @["plain/login"], $kept
    doAssert readFile(login) == "an edit"
  doAssert readFile(other) == "other", "the other entries are restored"
  for kind, path in walkDir(repo / "plain"):
    doAssert not path.extractFilename.startsWith(".nimvault-"),
      "the staged plaintext of a kept file stayed behind: " & path
  let report = unsealReport(repo, cfg)
  doAssert "plain/login" in report and "--overwrite" in report, report
  echo "PASS: an edit that no seal stored stays, and the rest is restored"

block sealedAgainAfterTheEdit:
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  writeFile(login, "third")
  seal(repo, cfg)
  # The new record is not committed. What it says is no edit all the same.
  doAssert unseal(repo, cfg).len == 0
  doAssert readFile(login) == "third"
  echo "PASS: a file the newest seal stored is no edit"

block earlierCopyIsReplaced:
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  writeFile(login, "first")
  let kept = unseal(repo, cfg)
  doAssert kept.len == 0, $kept
  doAssert readFile(login) == "second"
  when not defined(windows):
    doAssert getFilePermissions(login) == {fpUserRead, fpUserWrite}
  echo "PASS: a copy from an earlier seal is replaced"

block missingFileIsRestored:
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  removeFile(login)
  doAssert unseal(repo, cfg).len == 0
  doAssert readFile(login) == "second"
  echo "PASS: a missing file is restored"

block copyFromAMergedBranchIsReplaced:
  ## The merge took the version of `main`, so a history that follows only the
  ## parent it agrees with leaves the commit of the branch out.
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  discard must("git checkout -q -b side", repo)
  writeFile(login, "from the side")
  seal(repo, cfg)
  commit(repo, "side")
  discard must("git checkout -q main", repo)
  writeFile(login, "from main")
  seal(repo, cfg)
  commit(repo, "main")
  discard must("git -c commit.gpgsign=false merge -q -s ours -m merge side", repo)
  writeFile(login, "from the side")
  let kept = unseal(repo, cfg)
  doAssert kept.len == 0, $kept
  doAssert readFile(login) == "from main"
  echo "PASS: a copy that a merged branch had sealed is replaced"

block nothingToAskWithoutCommits:
  let (repo, cfg) = newVault("keep_edits = yes\n", history = false)
  let login = repo / "plain" / "login"
  writeFile(login, "first")
  doAssert unseal(repo, cfg) == @["plain/login"]
  doAssert readFile(login) == "first"
  echo "PASS: without a history a file that differs stays"

block forgedRecordInTheHistoryCountsForNothing:
  ## Whoever can push a commit could otherwise have an edit written over: a
  ## record that names its digest and carries no signature.
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  let entry = loadManifest(repo, verifySig = true, cfg = cfg)[0]
  let record = findEntryFile(repo, cfg, entry.id)
  let good = readFile(record)
  let plain = gpgHome / "forged"
  writeFile(plain, EntryHeader & "\n" & entry.id & "\t" & entry.path & "\t" &
            entry.hash & "\tfile\t" & sha256sumBytes("an edit") & "\t\n")
  discard must("gpg --batch --yes --trust-model always -r " & keyId & " -o " &
               record.quoteShell & " -e " & plain.quoteShell)
  commit(repo, "forged")
  writeFile(record, good)
  commit(repo, "good again")
  writeFile(login, "an edit")
  doAssert unseal(repo, cfg) == @["plain/login"]
  doAssert readFile(login) == "an edit"
  echo "PASS: an unsigned record in the history is no seal"

block editMadeWhileTheHistoryIsRead:
  let (repo, cfg) = newVault("keep_edits = yes\n")
  let login = repo / "plain" / "login"
  writeFile(login, "first")
  unsealHistoryReadHook = proc(destPath: string) =
    writeFile(destPath, "written meanwhile")
  let kept =
    try: unseal(repo, cfg)
    finally: unsealHistoryReadHook = nil
  doAssert kept == @["plain/login"], $kept
  doAssert readFile(login) == "written meanwhile"
  echo "PASS: an edit made while the history is read stays"

when not defined(windows):
  block unreadableFileStays:
    ## Root reads every file, so there is nothing to test for it.
    let (repo, cfg) = newVault("keep_edits = yes\n")
    let login = repo / "plain" / "login"
    writeFile(login, "an edit")
    setFilePermissions(login, {})
    var readable = true
    try: discard readFile(login)
    except IOError: readable = false
    if readable:
      echo "SKIP: a file without read permission (this user reads it)"
    else:
      let kept = unseal(repo, cfg)
      setFilePermissions(login, {fpUserRead, fpUserWrite})
      doAssert kept == @["plain/login"], $kept
      doAssert readFile(login) == "an edit"
      echo "PASS: a file that cannot be read stays"

  block symbolicLinkIsReplaced:
    let (repo, cfg) = newVault("keep_edits = yes\n")
    let login = repo / "plain" / "login"
    let target = repo / "elsewhere"
    writeFile(target, "somebody else's")
    removeFile(login)
    createSymlink(target, login)
    doAssert unseal(repo, cfg).len == 0
    doAssert not symlinkExists(login)
    doAssert readFile(login) == "second"
    doAssert readFile(target) == "somebody else's"
    echo "PASS: a symbolic link is replaced and its target stays"

block combinedManifest:
  ## A vault of an older version has all rows in one file and no records.
  let repo = expandFilename(createTempDir("nimvault_keep_", "_combined"))
  discard must("git init -q -b main", repo)
  discard must("git config user.name Fixture", repo)
  discard must("git config user.email keep@nimvault.test", repo)
  createDir(repo / "plain")
  ensureVaultDir(repo)
  writeFile(vaultDir(repo) / "config",
            &"recipient = {keyId}\nroot = repo\nkeep_edits = yes\n")
  let cfg = initGpgConfig("", repo)
  let login = repo / "plain" / "login"
  let id = genId()
  for says in ["first", "second"]:
    writeFile(login, says)
    let blob = crypto.blobPath(repo, cfg, id)
    encryptFile(cfg, login, blob)
    saveManifest(repo, @[(id, "plain/login", sha256sum(blob), ekFile,
                          sha256sum(login))], cfg, sealKey(cfg))
    commit(repo, says)
  doAssert not hasSplitEntries(repo)
  writeFile(login, "first")
  doAssert unseal(repo, cfg).len == 0
  doAssert readFile(login) == "second"
  writeFile(login, "an edit")
  doAssert unseal(repo, cfg) == @["plain/login"]
  doAssert readFile(login) == "an edit"
  echo "PASS: a combined manifest answers from its own history"

block commandLine:
  let (plainRepo, _) = newVault()
  let (keepRepo, _) = newVault("keep_edits = yes\n")
  for (repo, args, want, code) in [
      (plainRepo, @["unseal"], "second", 0),
      (plainRepo, @["unseal", "--keep-edits"], "an edit", 4),
      (keepRepo, @["unseal"], "an edit", 4),
      (keepRepo, @["unseal", "plain/login"], "an edit", 4),
      (keepRepo, @["unseal", "--overwrite"], "second", 0),
      (keepRepo, @["unseal", "--keep-edits", "--overwrite"], "an edit", 1)]:
    let login = repo / "plain" / "login"
    writeFile(login, "an edit")
    let got = cli(repo, args)
    doAssert got.code == code, $args & " ends with " & $got.code & "\n" & got.outp
    doAssert readFile(login) == want, $args & "\n" & got.outp
    if code == 4:
      doAssert "    plain/login\n" in got.outp, got.outp
      doAssert "Unsealed 0 file(s)." in got.outp, got.outp
  echo "PASS: --keep-edits, --overwrite and the exit code 4"

block settingIsYesOrNo:
  let (repo, _) = newVault()
  let config = vaultDir(repo) / "config"
  let before = readFile(config)
  writeFile(config, before & "keep_edits = no\n")
  doAssert not initGpgConfig("", repo).keepEdits
  writeFile(config, before & "keep_edits = perhaps\n")
  var said = ""
  try: discard initGpgConfig("", repo)
  except NimvaultError as e: said = e.msg
  doAssert "keep_edits" in said and "perhaps" in said, said
  echo "PASS: keep_edits takes yes or no"
