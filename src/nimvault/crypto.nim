## Backend dispatch: route encryption and decryption to gpg or age.
##
## Kept in its own module so neither backend has to know the other exists, and
## so the choice is made in exactly one place rather than at each call site.

import std/[os, osproc, strformat, strutils, posix, sysrand, tables]
from ./gpg import GpgConfig, nvRaise, gpgEncrypt, gpgDecrypt, gpgDecryptToString,
                  gpgStatusHas, gpgParallelism, sha256sum, gpgVerdict, vaultSigners,
                  gpgAgentRefused, nvSpawn, prepareOwnedFile, withOwnedFd,
                  signingKey, AgeGpgSigner, pinentryInsert, gpgFailureCode
from ./age import ageEncrypt, ageDecrypt, ageDecryptToString, ageDecryptBytesToString, sshSign,
                  sshVerify, ageBinary, ageIdentityPath
from ./fsat import ONoFollow, ODirectory, exchangeProcess, shredRegular, burnString, replacePath
when defined(windows):
  from ./fsat import ownerOnlyPath, commitFd, openNoFollowWrite, openDirNoFollow

when defined(windows):
  proc runtimeOwnerTag*(): string =
    ## Per-user directory name. Windows has no uid; the account name is folded
    ## into characters that are legal in a path.
    var u = getEnv("USERNAME")
    if u.len == 0: u = "user"
    for c in u:
      if c in {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.'}: result.add(c)
      else: result.add('_')
    if result.len == 0: result = "user"

when not defined(windows):
  proc openOwnerDir(dir: string, create: bool): cint =
    ## Directory fd for `dir`, mode 0700, owned by this uid. `O_NOFOLLOW` plus
    ## `fchmod` on that fd: a path `chmod` after `lstat` can be swung onto a
    ## symlink in between, and `chmod` follows it.
    if dir.len == 0 or '\0' in dir:
      nvRaise("FATAL: invalid directory")
    if symlinkExists(dir):
      nvRaise(&"FATAL: refusing runtime directory symlink: {dir}")
    if not dirExists(dir):
      if not create:
        nvRaise(&"FATAL: directory does not exist: {dir}")
      if posix.mkdir(dir.cstring, 0o700.Mode) != 0 and posix.errno != posix.EEXIST:
        nvRaise(&"FATAL: cannot create runtime directory: {dir}")
    if symlinkExists(dir):
      nvRaise(&"FATAL: refusing runtime directory symlink: {dir}")
    result = posix.open(dir.cstring,
      posix.O_RDONLY or ODirectory or ONoFollow or posix.O_CLOEXEC)
    if result < 0:
      nvRaise(&"FATAL: refusing runtime directory symlink: {dir}")
    var st: posix.Stat
    if posix.fstat(result, st) != 0:
      discard posix.close(result)
      nvRaise(&"FATAL: cannot stat runtime directory: {dir}")
    if not posix.S_ISDIR(st.st_mode):
      discard posix.close(result)
      nvRaise(&"FATAL: runtime directory is not a directory: {dir}")
    if st.st_uid != posix.getuid():
      discard posix.close(result)
      nvRaise(&"FATAL: runtime directory is not owned by this user: {dir}")
    if posix.fchmod(result, 0o700.Mode) != 0:
      discard posix.close(result)
      nvRaise(&"FATAL: cannot restrict runtime directory: {dir}")


proc ensureOwnerDir*(dir: string) =
  ## Create `dir` mode 0700, or tighten a directory this user already owns.
  ## A symlink or another uid's directory is refused: plaintext and data keys
  ## are written underneath it. On Windows the same restriction is a DACL
  ## that grants the current user alone.
  when defined(windows):
    if symlinkExists(dir):
      nvRaise(&"FATAL: refusing runtime directory symlink: {dir}")
    if not dirExists(dir):
      createDir(dir)
    if symlinkExists(dir):
      nvRaise(&"FATAL: refusing runtime directory symlink: {dir}")
    if not dirExists(dir):
      nvRaise(&"FATAL: cannot create runtime directory: {dir}")
    if not ownerOnlyPath(dir):
      nvRaise(&"FATAL: cannot restrict runtime directory: {dir}")
  else:
    discard posix.close(openOwnerDir(dir, true))

proc privateWorkDir*(): string =
  ## Owner-only directory for plaintext and data keys that must not land in
  ## `.vault/` or under a shared `/tmp` name. Prefer `$XDG_RUNTIME_DIR` so
  ## the bytes die with the login; fall back to a 0700 directory named by
  ## uid under the process temp area.
  let xdg = getEnv("XDG_RUNTIME_DIR")
  let parent =
    if xdg.len > 0 and dirExists(xdg): xdg / "nimvault"
    else:
      when defined(windows):
        getTempDir() / ("nimvault-" & runtimeOwnerTag())
      else:
        getTempDir() / &"nimvault-{getuid()}"
  ensureOwnerDir(parent)
  var buf: array[8, byte]
  if not urandom(buf):
    nvRaise("FATAL: cannot read random bytes for a work directory")
  var id = ""
  for b in buf:
    id.add(b.toHex(2).toLowerAscii())
  result = parent / id
  when defined(windows):
    createDir(result)
    if not dirExists(result) or not ownerOnlyPath(result):
      nvRaise(&"FATAL: cannot create work directory: {result}")
  else:
    if posix.mkdir(result.cstring, 0o700.Mode) != 0:
      nvRaise(&"FATAL: cannot create work directory: {result}")
    discard posix.close(openOwnerDir(result, false))

proc shredFile*(path: string) =
  ## Overwrite a regular file, then unlink it. A symlink is unlinked and not
  ## followed. Best effort: a filesystem that keeps old blocks can still
  ## recover them. Size comes from the descriptor: `getFileSize` follows a
  ## name that may no longer be the inode we opened, and `O_WRONLY` on a FIFO
  ## blocks.
  shredRegular(path)

proc discardPrivate*(dir: string) =
  ## Shred files under a work directory this process created, then remove it.
  if dir.len == 0 or symlinkExists(dir) or not dirExists(dir):
    return
  # `followFilter = {}` so a directory symlink planted under the work dir is
  # not descended into. The default follows directories.
  for path in walkDirRec(dir, yieldFilter = {pcFile, pcLinkToFile},
                         followFilter = {}):
    shredFile(path)
  try: removeDir(dir) except CatchableError: discard

proc publishPending*(src, dest: string) =
  ## Replace `dest` with `src`. A failed rename leaves `src` where it is:
  ## the record may already name those bytes, and deleting them would leave
  ## the record pointing at ciphertext that is no longer on disk.
  if replacePath(src, dest) != 0:
    nvRaise(&"FATAL: could not publish blob {dest}")

proc renameReplace*(src, dest: string) =
  ## `rename(2)` only. `moveFile` follows a symlink at `dest` when the two
  ## paths are on different devices and it falls back to a copy.
  if renameAt(src.cstring, dest.cstring) != 0:
    nvRaise(&"FATAL: could not replace {dest}")

proc renameOver*(src, dest: string) =
  ## `rename` replaces `dest` even when `dest` is a symlink, and does not
  ## follow it. The copy fallback in `moveFile` does follow, which writes
  ## plaintext through a symlink when the two paths are on different devices.
  if replacePath(src, dest) != 0:
    shredFile(src)
    nvRaise(&"FATAL: could not place plaintext at {dest}")

template withPrivateUmask*(body: untyped) =
  ## Decrypt/encrypt sidecars inherit the process umask. Force 077 so a
  ## typical 022 does not leave a world-readable plaintext next to the
  ## destination for the length of the batch. Windows applies the same
  ## restriction as a DACL on the runtime directory instead of a umask.
  when defined(windows):
    body
  else:
    let old = posix.umask(0o077.Mode)
    try:
      body
    finally:
      discard posix.umask(old)

proc ensureVaultDir*(repo: string) =
  ## `.vault/` holds ciphertext, but a crash can leave a plaintext sidecar
  ## in it. Mode 0700 means another uid on the box cannot scoop that file.
  ## `createDir` is mode 0777 masked by umask (0755 when umask is 022) and
  ## `setFilePermissions` follows a symlink, so a `.vault` symlink both
  ## widens the target and is chmod'd. Create 0700 and fchmod the fd.
  let d = repo / ".vault"
  when defined(windows):
    ensureOwnerDir(d)
  else:
    discard posix.close(openOwnerDir(d, true))

proc syncPath*(path: string) =
  ## Flush `path` to stable storage. Best effort: a file system that refuses
  ## the sync is not a reason to fail a command that otherwise succeeded.
  ##
  ## Rename is atomic against a concurrent *reader*, which is a different
  ## property from surviving a crash: the rename can reach disk before the
  ## bytes it points at, leaving a manifest that is present and empty. The
  ## orderings real file systems guarantee here are narrower than the idiom
  ## suggests (Bornholt et al., ASPLOS 2016, doi:10.1145/2872362.2872406;
  ## Chidambaram et al., SOSP 2013, doi:10.1145/2517349.2522726), so the
  ## durability is made explicit rather than assumed.
  when defined(windows):
    var fd = openNoFollowWrite(path)
    if fd < 0:
      fd = openDirNoFollow(path)
    if fd < 0:
      return
    discard commitFd(fd)
    discard close(fd)
  else:
    let fd = posix.open(path.cstring, O_RDONLY or ONoFollow or O_CLOEXEC)
    if fd < 0:
      return
    discard fsync(fd)
    discard close(fd)

proc syncParentDir*(path: string) =
  ## Persist the directory entry a rename just created.
  syncPath(path.parentDir)

proc usesAge*(cfg: GpgConfig): bool =
  cfg.backend == "age"

proc blobExt*(cfg: GpgConfig): string =
  ## Blobs and the manifest carry the extension of the primitive that made
  ## them. Giving both backends the same name would make a vault that cannot be
  ## read look like a vault that is empty, which is the worst of the available
  ## failure modes: silent and reassuring.
  if cfg.usesAge: ".age" else: ".gpg"

proc blobPath*(repo: string, cfg: GpgConfig, id: string): string =
  ## Where a blob lives for the configured backend.
  repo / ".vault" / (id & cfg.blobExt)

proc findBlob*(repo: string, cfg: GpgConfig, id: string): string =
  ## Locate a blob whichever backend wrote it. Reading falls back to the other
  ## extension so a vault mid-migration still opens; writing always uses the
  ## configured one.
  let mine = blobPath(repo, cfg, id)
  if fileExists(mine):
    return mine
  let other = repo / ".vault" / (id & (if cfg.usesAge: ".gpg" else: ".age"))
  if fileExists(other):
    return other
  return mine   ## report the expected path in the caller's "missing" error

proc resolveBlob*(repo: string, cfg: GpgConfig, id, expectedHash: string): string =
  ## The live blob when it matches `expectedHash`. A `.pending` sibling is
  ## the ciphertext a seal wrote before it could rename it into place; if
  ## that sibling is the one the record names, promote it.
  if expectedHash.len == 0:
    return findBlob(repo, cfg, id)
  let live = findBlob(repo, cfg, id)
  proc matches(path: string): bool =
    fileExists(path) and sha256sum(path) == expectedHash
  let pend = blobPath(repo, cfg, id) & ".pending"
  if matches(live):
    if fileExists(pend):
      try: removeFile(pend) except CatchableError: discard
    return live
  if matches(pend):
    let dest = blobPath(repo, cfg, id)
    if replacePath(pend, dest) != 0:
      if matches(dest): return dest
      if matches(live): return live
      return ""
    syncPath(dest)
    syncParentDir(dest)
    return dest
  return ""

proc manifestPath*(repo: string, cfg: GpgConfig): string =
  ## Path the configured backend would write. Use `findManifest` to read.
  repo / ".vault" / ("manifest" & cfg.blobExt)

proc findManifest*(repo: string, cfg: GpgConfig): string =
  ## Locate an existing manifest whichever backend wrote it, and refuse to
  ## treat a manifest this configuration cannot read as an absent one.
  let mine = manifestPath(repo, cfg)
  if fileExists(mine):
    return mine
  let other = repo / ".vault" / ("manifest" & (if cfg.usesAge: ".gpg" else: ".age"))
  if fileExists(other):
    let want = if cfg.usesAge: "gpg" else: "age"
    nvRaise(&"FATAL: this vault was sealed with the {want} backend.\n" &
            &"  Found: {other}\n" &
            &"  Set `backend = {want}` in .vault/config (and its identity or recipient).")
  return ""

proc encryptFile*(cfg: GpgConfig, inPath, outPath: string) =
  if cfg.usesAge: ageEncrypt(cfg, inPath, outPath)
  else: gpgEncrypt(cfg, inPath, outPath)

proc decryptFile*(cfg: GpgConfig, inPath, outPath: string, verifySig = false) =
  ## age carries no signature, so `verifySig` has nothing to check per blob.
  ## That is not a weakening: the manifest records each blob's SHA-256 and the
  ## callers verify it before decrypting, with the manifest itself signed.
  if cfg.usesAge: ageDecrypt(cfg, inPath, outPath)
  else: gpgDecrypt(cfg, inPath, outPath, verifySig)

proc decryptToString*(cfg: GpgConfig, inPath: string, verifySig = false,
                      checkPresent = false): string =
  if cfg.usesAge: ageDecryptToString(cfg, inPath)
  else: gpgDecryptToString(cfg, inPath, verifySig, checkPresent)

type Decrypted* = tuple[plain, err: string]
  ## One file's plaintext, or the message `decryptToString` would have raised.

proc verifyAndDecryptToString*(cfg: GpgConfig, inPath: string, verifySig = false,
                               checkPresent = false): string

proc decryptManyToString*(cfg: GpgConfig, paths: seq[string],
                          verifySig = false, checkPresent = false): seq[Decrypted] =
  ## `decryptToString` over many small files, in the same order, with no
  ## raise: each failure comes back as its message. gpg runs
  ## `gpgParallelism()` processes at a time; a vault of a few hundred split
  ## records otherwise pays one process start and one agent round trip per
  ## record, in series, on every command that loads the manifest. age stays
  ## sequential, since its decrypt is in-process fast.
  result = newSeq[Decrypted](paths.len)
  if cfg.usesAge:
    for i, path in paths:
      try:
        let plain =
          if verifySig or checkPresent:
            verifyAndDecryptToString(cfg, path, verifySig, checkPresent)
          else:
            ageDecryptToString(cfg, path)
        result[i] = (plain, "")
      except CatchableError as err:
        result[i] = ("", err.msg)
    return
  let batch = gpgParallelism()
  let allowed = if verifySig or checkPresent: vaultSigners(cfg) else: @[]
  var retry: seq[int] = @[]
  for start in countup(0, paths.high, batch):
    let stop = min(start + batch - 1, paths.high)
    var procs: seq[(int, Process)] = @[]
    for i in start .. stop:
      var args = @["--batch", "--yes", "--quiet", "--status-fd", "2",
                   "-d", "-o", "-", "--", paths[i]]
      pinentryInsert(args)
      procs.add((i, nvSpawn("gpg", args, {poUsePath})))
    for (i, p) in procs:
      var none = ""
      let got = exchangeProcess(p, none, -1)
      if gpgAgentRefused(got.err, got.code):
        # Retried alone below: the refusal comes from concurrent decrypts.
        var dropped = got.output
        burnString(dropped)
        retry.add(i)
        continue
      let problem = gpgVerdict(got.err, paths[i], got.code, verifySig, allowed,
                               checkPresent)
      if problem.len > 0:
        var dropped = got.output
        burnString(dropped)
        result[i] = ("", problem)
      else:
        result[i] = (got.output, "")
  for i in retry:
    try:
      result[i] = (gpgDecryptToString(cfg, paths[i], verifySig, checkPresent), "")
    except CatchableError as err:
      result[i] = ("", err.msg)

type RecordStamp = tuple[dev, ino, size, mtimeSec, mtimeNsec,
                       ctimeSec, ctimeNsec: int64]

proc recordStamp(path: string): RecordStamp =
  ## Identity of the inode we decrypted, not just mtime. `utimensat` restores
  ## mtime and leaves ctime changed; a rename-replace changes the inode.
  var st: posix.Stat
  if posix.stat(path.cstring, st) != 0:
    raiseOSError(osLastError())
  (st.st_dev.int64, st.st_ino.int64, st.st_size.int64,
   st.st_mtim.tv_sec.int64, st.st_mtim.tv_nsec.int64,
   st.st_ctim.tv_sec.int64, st.st_ctim.tv_nsec.int64)

var recordCache {.threadvar.}: Table[string, tuple[stamp: RecordStamp, plain: string]]
  ## Plaintext of the split records this process decrypted, with the inode
  ## stamp each was read at. A record rewritten since is read again. Only a
  ## read that checks no signature may be answered from here: a load that
  ## verifies always decrypts, so the cache never stands in for a signature
  ## check.

proc recordCacheKey(cfg: GpgConfig, path: string): string =
  ## What one identity could open says nothing about another, so the key
  ## carries the keyring and the age identity next to the path. A process
  ## that switches either (a library caller, the tests) reads again.
  getEnv("GNUPGHOME") & "\n" & cfg.backend & "\n" & cfg.identity & "\n" & path

proc rememberRecord*(cfg: GpgConfig, path, plain: string) =
  try:
    recordCache[recordCacheKey(cfg, path)] = (recordStamp(path), plain)
  except OSError:
    discard

proc recalledRecord*(cfg: GpgConfig, path: string): string =
  ## The cached plaintext of `path` when the file has not moved since this
  ## identity read it; empty otherwise.
  let key = recordCacheKey(cfg, path)
  if not recordCache.hasKey(key):
    return ""
  let (stamp, plain) = recordCache[key]
  try:
    if recordStamp(path) == stamp: plain else: ""
  except OSError:
    ""

proc effectiveSigner*(cfg: GpgConfig): string =
  ## An empty signer means the config was built without going through
  ## `initGpgConfig`, which library callers and tests legitimately do. Treat it
  ## as the long-standing behaviour rather than as an error: a vault that
  ## worked before this dispatch existed must keep working.
  if cfg.signer.len > 0: cfg.signer
  elif cfg.usesAge: "ssh"
  else: "gpg"

proc signManifest*(cfg: GpgConfig, path: string) =
  ## gpg signs while encrypting, so it needs nothing here. age does not sign at
  ## all, which is why an age vault defaults to an ssh signer.
  case cfg.effectiveSigner
  of "ssh": sshSign(cfg, path)
  of "gpg":
    if cfg.usesAge:
      nvRaise("FATAL: " & AgeGpgSigner)
  of "none": discard
  else: nvRaise(&"FATAL: unknown signer: {cfg.signer}")

proc publishSigned*(cfg: GpgConfig, tmp, dest: string) =
  ## Move freshly encrypted `tmp` over `dest` along with its detached
  ## signature. The signature is made over `tmp` first, so a signer that
  ## fails leaves `dest` and the signature that covers it untouched; signing
  ## `dest` after the rename put new ciphertext under the old signature, or
  ## under none once ssh-keygen had removed it. The two renames are not one
  ## step: a crash between them leaves the new signature at `<dest>.sig` and
  ## the record it covers at `<dest>.tmp`; moving that file over `dest`
  ## finishes the write.
  let tmpSig = tmp & ".sig"
  try:
    signManifest(cfg, tmp)
  except CatchableError:
    for leftover in [tmp, tmpSig]:
      try: removeFile(leftover) except CatchableError: discard
    raise
  syncPath(tmp)
  if fileExists(tmpSig):
    syncPath(tmpSig)
    # `moveFile` copies through a symlink when rename returns EXDEV.
    if renameAt(tmpSig.cstring, (dest & ".sig").cstring) != 0:
      nvRaise(&"FATAL: could not publish signature {dest}.sig")
  if renameAt(tmp.cstring, dest.cstring) != 0:
    nvRaise(&"FATAL: could not publish {dest}")
  syncParentDir(dest)

proc verifyManifest*(cfg: GpgConfig, path: string, requireSig: bool,
                     checkPresent = false) =
  ## `checkPresent` (`--allow-unsigned`) lets a missing detached signature
  ## pass and still verifies one that is there.
  if not requireSig:
    if checkPresent and cfg.effectiveSigner == "ssh" and fileExists(path & ".sig"):
      sshVerify(cfg, path)
    return
  case cfg.effectiveSigner
  of "ssh": sshVerify(cfg, path)
  of "gpg":
    # Checked inline while decrypting, which an age record has nothing for.
    if cfg.usesAge:
      nvRaise("FATAL: signature verification failed: " & AgeGpgSigner)
  of "none":
    nvRaise("FATAL: signature required but this vault is configured with " &
            "`signer = none`.\n  Pass --allow-unsigned to read it anyway.")
  else: nvRaise(&"FATAL: unknown signer: {cfg.signer}")

proc verifyAndDecryptToString*(cfg: GpgConfig, inPath: string, verifySig = false,
                               checkPresent = false): string =
  ## Verify and decrypt one ciphertext while reading it only once where
  ## detached signatures are used.
  let signer =
    if cfg.signer.len > 0: cfg.signer
    elif cfg.usesAge: "ssh"
    else: "gpg"
  if cfg.usesAge and signer == "ssh":
    let cipher = readFile(inPath)
    if verifySig or (checkPresent and fileExists(inPath & ".sig")):
      sshVerify(cfg, inPath, cipher)
    return ageDecryptBytesToString(cfg, cipher)
  if verifySig or checkPresent:
    verifyManifest(cfg, inPath, verifySig, checkPresent)
  decryptToString(cfg, inPath, verifySig, checkPresent)

proc signaturesInBand*(cfg: GpgConfig): bool =
  ## Whether decrypting a blob also proves who wrote it.
  ##
  ## gpg reports GOODSIG/BADSIG on its status stream while decrypting, so the
  ## per-blob check is free. age produces no such thing, and callers that
  ## insist on GOODSIG would reject every age blob. For those vaults the
  ## equivalent guarantee is assembled differently: the manifest is signed, and
  ## it records a digest of each blob that unseal and get verify before
  ## decrypting. Skipping the in-band check is therefore not a relaxation, it
  ## is the same property established one level up.
  not cfg.usesAge

proc decryptProcess*(cfg: GpgConfig, inPath, outPath: string): Process =
  ## Spawn a decryption of inPath to outPath. Both backends decrypt as a
  ## subprocess with the same shape, which is what lets the batching in
  ## `unseal` and `status` stay backend-agnostic. The output file is created
  ## here, mode 0600 and not a symlink, before `-o` names it.
  prepareOwnedFile(outPath)
  if cfg.usesAge:
    nvSpawn(ageBinary(),
      @["-d", "-i", ageIdentityPath(cfg), "-o", outPath, "--", inPath],
      {poUsePath})
  else:
    var args = @["--batch", "--yes", "--quiet", "--status-fd", "2",
                 "-d", "-o", outPath, "--", inPath]
    pinentryInsert(args)
    nvSpawn("gpg", args, {poUsePath})

proc decryptStream*(cfg: GpgConfig, inPath: string): Process =
  ## Spawn a decryption of `inPath` that writes the plaintext to stdout and,
  ## for gpg, its status lines to stderr. Where the bytes land is the
  ## caller's choice, so no path is handed to the backend.
  if cfg.usesAge:
    nvSpawn(ageBinary(),
      @["-d", "-i", ageIdentityPath(cfg), "--", inPath],
      {poUsePath})
  else:
    var args = @["--batch", "--yes", "--quiet", "--status-fd", "2",
                 "-d", "-o", "-", "--", inPath]
    pinentryInsert(args)
    nvSpawn("gpg", args, {poUsePath})

proc encryptFileTo*(cfg: GpgConfig, recipients: seq[string],
                    inPath, outPath: string, sign = true) =
  ## Encrypt to several recipients at once. Both backends take repeated
  ## recipient flags and wrap the payload key to each, which is what lets one
  ## key file be readable by exactly the machines a group names.
  ##
  ## `sign = false` for material every recipient must be able to read on its
  ## own. gpg exits non-zero when it cannot *verify* a signature, even though
  ## it decrypted the content perfectly well, so a signed file is unreadable to
  ## any machine that does not also hold the signer's public key. Demanding
  ## that every machine import every other machine's key in order to read is
  ## the wrong coupling, and it buys nothing here: the manifest is the trust
  ## root, it is signed, and it records the digest of every blob. A tampered
  ## key file yields a decryption failure, not a forged plaintext.
  if recipients.len == 0:
    nvRaise("FATAL: no recipients to encrypt to")
  var args: seq[string] = @[]
  if cfg.usesAge:
    for r in recipients:
      if r.len == 0 or r[0] == '-' or '\n' in r or '\r' in r or '\0' in r:
        nvRaise("FATAL: invalid recipient")
      args.add("-r")
      args.add(r)
    args.add(@["--", inPath])
    withOwnedFd(outPath, fd):
      let p = nvSpawn(ageBinary(), args, {poUsePath})
      var none = ""
      let got = exchangeProcess(p, none, fd)
      if got.code != 0 or got.writeErr != 0:
        shredRegular(outPath)
        nvRaise(&"FATAL: age encrypt failed (exit {got.code}):\n{got.err}")
  else:
    args.add(@["--batch", "--yes", "--quiet", "--no-options", "--no-encrypt-to",
               "--trust-model", "always"])
    pinentryInsert(args)
    if sign:
      let signer = signingKey(cfg)
      args.add(@["--local-user", signer, "--sign"])
    args.add("-e")
    for r in recipients:
      if r.len == 0 or r[0] == '-' or '\n' in r or '\r' in r or '\0' in r:
        nvRaise("FATAL: invalid recipient")
      args.add("--recipient=" & r)
    args.add(@["--set-filename", "", "-o", "-", "--", inPath])
    withOwnedFd(outPath, fd):
      let p = nvSpawn("gpg", args, {poUsePath})
      var none = ""
      let got = exchangeProcess(p, none, fd)
      if got.code != 0 or got.writeErr != 0:
        shredRegular(outPath)
        nvRaise(&"FATAL: gpg encrypt failed (exit {got.code}):\n{got.err}",
                gpgFailureCode(got.err))

proc rejectOperand(value, what: string) =
  if value.len == 0 or value[0] == '-' or '\n' in value or '\r' in value or
     '\0' in value:
    nvRaise(&"FATAL: invalid {what}")

proc encryptProcess*(cfg: GpgConfig, inPath, outPath: string): Process =
  prepareOwnedFile(outPath)
  if cfg.usesAge:
    rejectOperand(cfg.recipient, "recipient")
    nvSpawn(ageBinary(),
      @["-r", cfg.recipient, "-o", outPath, "--", inPath],
      {poUsePath})
  else:
    rejectOperand(cfg.recipient, "recipient")
    let signer = signingKey(cfg)
    var args = @[
      "--batch", "--yes", "--quiet", "--no-options", "--no-encrypt-to",
      "--trust-model", "always",
      "--local-user", signer,
      "--sign", "-e", "--recipient=" & cfg.recipient,
      "--set-filename", "", "-o", outPath, "--", inPath]
    pinentryInsert(args)
    nvSpawn("gpg", args, {poUsePath})
