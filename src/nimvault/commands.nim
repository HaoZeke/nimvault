## Vault commands: seal, unseal, add, rm, mv, list, status, scan.
##
## All commands take a repo path and GpgConfig.
## Parallel GPG via startProcess with direct invocation (no shell).

import std/[os, osproc, strutils, strformat, streams, terminal, sets, sequtils,
            tables, posix, json, algorithm]
import ./gpg, ./manifest, ./crypto, ./lock, ./dek, ./fsat, ./vaultlog
from ./tlog import toHexLower
# NimvaultError, nvRaise, nvQuiet from gpg

proc recordsNeedSig(cfg: GpgConfig): bool =
  ## `signer = none` vaults have no record signature to check.
  cfg.effectiveSigner != "none"

proc readerLog(repo: string, cfg: GpgConfig, allowUnsigned: bool): VaultLog =
  ## The vault log for a command that reads. `--allow-unsigned` waives
  ## signatures, and a checkpoint signature is one of them. A `signer = none`
  ## vault has none to waive: its log still says what every file hashes to
  ## and what this checkout has seen, so it is checked either way.
  if allowUnsigned and recordsNeedSig(cfg): VaultLog()
  else: beginLog(repo, cfg)

proc banner(msg: string) =
  if nvQuiet: return
  let w = terminalWidth()
  let line = repeat('-', min(w, 72))
  echo ""
  echo line
  styledEcho fgCyan, styleBright, "  ", msg
  echo line

proc nvEcho(msg: string) =
  ## Progress output for CLI; suppressed when nvQuiet (C ABI / MCP in-process).
  if nvQuiet: return
  echo msg

proc assertStoreable(path: string) =
  ## The record is a single TSV line. A tab or newline in the path shifts
  ## columns, so the hash and the data key are no longer the fields they claim.
  if '\n' in path or '\r' in path or '\t' in path or '\0' in path:
    nvRaise("FATAL: path contains a character the manifest cannot store")

proc normalizedBase(path: string): string =
  let n = normalizedPath(path)
  if n == "/":
    "/"
  else:
    n.strip(leading = false, trailing = true, chars = {'/'})

proc insideBase(base, path: string): bool =
  let n = normalizedPath(path)
  if base == "/":
    n.startsWith("/")
  else:
    n == base or n.startsWith(base & "/")

proc boundaryBase(cfg: GpgConfig, dest: string): string =
  if cfg.root.len > 0:
    return normalizedBase(cfg.root)
  let home = normalizedBase(getHomeDir())
  if insideBase(home, dest):
    home
  else:
    ""

proc resolvedBase(base: string): string =
  ## `base` with its symlinks resolved, to compare with an `expandFilename`
  ## result, which resolves those too.
  try:
    normalizedBase(expandFilename(base))
  except OSError:
    base

proc assertResolvedWithinBoundary(cfg: GpgConfig, absPath: string) =
  ## A lexical ~/ path can still resolve outside HOME through a symlink.
  let base = boundaryBase(cfg, absPath)
  if base.len == 0:
    return
  let real = expandFilename(absPath)
  if not insideBase(resolvedBase(base), real):
    nvRaise(&"FATAL: refusing path outside the vault root: {absPath}")

proc assertParentWithinBoundary(cfg: GpgConfig, dest, absDir: string) =
  ## `absDir` is the parent of `dest`, resolved as far as currently-existing
  ## components go. The final file may not exist yet, so this check is
  ## lexical against the resolved boundary root. The boundary comes from
  ## `dest` as written: with no root, a path under $HOME stays under $HOME
  ## however its parents resolve by now.
  let base = boundaryBase(cfg, dest)
  if base.len == 0:
    return
  if not insideBase(resolvedBase(base), normalizedPath(absDir)):
    nvRaise(&"FATAL: refusing path outside the vault root: {absDir}")

proc assertAncestorsContained(cfg: GpgConfig, repo, path, verb: string) =
  ## Refuse a directory symlink above `path` that resolves outside the vault
  ## root (or $HOME). The final component is the caller's to judge.
  if not isPathSafe(cfg, storePath(cfg, path, repo)):
    nvRaise(&"FATAL: refusing to {verb} outside the vault root: {path}")
  let base = boundaryBase(cfg, path)
  if base.len == 0:
    return
  if not insideBase(base, path):
    nvRaise(&"FATAL: refusing to {verb} outside the vault root: {path}")
  let parent = path.parentDir
  if parent.len == 0:
    return
  let rel = relativePath(parent, base)
  if rel.startsWith(".."):
    nvRaise(&"FATAL: refusing to {verb} through a directory symlink: {path}")
  let real = resolvedBase(base)
  var acc = base
  for part in rel.split(DirSep):
    if part.len == 0 or part == ".":
      continue
    if part == "..":
      nvRaise(&"FATAL: refusing to {verb} through a directory symlink: {path}")
    acc = acc / part
    if symlinkExists(acc):
      if not insideBase(real, expandFilename(acc)):
        nvRaise(&"FATAL: refusing to {verb} through a directory symlink: {path}")
    elif not dirExists(acc):
      break

proc assertWritePath(cfg: GpgConfig, repo, dest: string) =
  ## The final path may itself be a symlink: `rename` replaces it.
  ## `createDir` would follow an ancestor and write the plaintext outside.
  assertAncestorsContained(cfg, repo, dest, "write")

proc assertReadPath(cfg: GpgConfig, repo, src: string) =
  ## Plaintext a record names is read only from inside the vault root (or
  ## $HOME). A swapped directory or file symlink would otherwise put another
  ## file's bytes into the blob that record vouches for.
  assertAncestorsContained(cfg, repo, src, "read")
  assertResolvedWithinBoundary(cfg, src)

type StagedPath = ref object
  ## One entry's plaintext staged beside its destination: the opened parent
  ## directory and the staging file created in it. Both stay open only until
  ## that entry is placed or discarded.
  dirFd: cint
  fd: cint
  dirPath: string
  destPath: string
  destName: string
  tmpName: string
  boundaryBase: string
  boundaryReal: string
  placed: bool

when defined(nimvaultTest):
  ## Test seam: run after the pre-rename checks and before renameat.
  var unsealBeforeRenameHook*: proc(destPath: string) {.closure.}

proc resolvedParentForWrite(path: string): string =
  ## Resolve the existing prefix of `path.parentDir` once, then append any
  ## missing tail components. This keeps symlinked HOME/root paths working
  ## while still letting the later descriptor walk refuse swapped symlinks.
  var parent = normalizedPath(path.parentDir)
  if parent.len == 0:
    parent = "/"
  if dirExists(parent):
    return normalizedPath(expandFilename(parent))
  var missing: seq[string] = @[]
  var cur = parent
  while cur.len > 1 and not dirExists(cur):
    missing.insert(cur.extractFilename, 0)
    cur = cur.parentDir
  if not dirExists(cur):
    nvRaise(&"FATAL: cannot resolve parent directory: {path}")
  result = normalizedPath(expandFilename(cur))
  for part in missing:
    result = result / part

proc openDirFd(path: string, createMissing: bool): cint =
  ## Open `path` without following directory symlinks. Missing components are
  ## created when `createMissing` is true.
  let norm = normalizedPath(path)
  if not norm.isAbsolute:
    nvRaise(&"FATAL: expected an absolute path, got: {path}")
  let flags = posix.O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC
  result = posix.open("/".cstring, flags)
  if result < 0:
    nvRaise("FATAL: cannot open / for secure path walk")
  if norm == "/":
    return
  for part in norm.split(DirSep):
    if part.len == 0 or part == ".":
      continue
    if part == "..":
      discard posix.close(result)
      nvRaise(&"FATAL: refusing parent component in path: {path}")
    var next = openAt(result, part.cstring, flags)
    if next < 0 and createMissing and posix.errno == posix.ENOENT:
      if mkdirAt(result, part.cstring, 0o777.Mode) != 0 and posix.errno != posix.EEXIST:
        discard posix.close(result)
        nvRaise(&"FATAL: cannot create destination directory under {path}")
      next = openAt(result, part.cstring, flags)
    if next < 0:
      discard posix.close(result)
      if posix.errno == posix.ELOOP:
        nvRaise(&"FATAL: refusing directory symlink on write path: {path}")
      nvRaise(&"FATAL: cannot open destination directory: {path}")
    discard posix.close(result)
    result = next

proc stageBeside(dest: string, cfg: GpgConfig): StagedPath =
  ## Create the staging file under an opened parent descriptor and keep it
  ## open. The plaintext is written through that descriptor, so a later swap
  ## of a name in the path cannot redirect it.
  let parent = resolvedParentForWrite(dest)
  assertParentWithinBoundary(cfg, dest, parent)
  let dirFd = openDirFd(parent, createMissing = true)
  let tmpName = ".nimvault-" & genId() & ".tmp"
  let fd = openAt(dirFd, tmpName.cstring,
                  posix.O_WRONLY or posix.O_CREAT or posix.O_EXCL or
                  O_CLOEXEC or ONoFollow, 0o600.Mode)
  if fd < 0:
    discard posix.close(dirFd)
    nvRaise(&"FATAL: cannot create temporary plaintext in {parent}")
  let base = boundaryBase(cfg, dest)
  result = StagedPath(
    dirFd: dirFd,
    fd: fd,
    dirPath: parent,
    destPath: normalizedPath(dest),
    destName: dest.extractFilename,
    tmpName: tmpName,
    boundaryBase: base,
    boundaryReal: if base.len > 0: resolvedBase(base) else: "")

proc openParentFromBoundary(sp: StagedPath): cint =
  ## Re-open the destination parent by the path as written, from the boundary
  ## root, with O_NOFOLLOW on every component.
  if sp.boundaryBase.len == 0 or sp.boundaryReal.len == 0:
    return -1
  let parent = normalizedPath(sp.destPath.parentDir)
  if not insideBase(sp.boundaryBase, parent):
    return -1
  let rel = relativePath(parent, sp.boundaryBase)
  let flags = posix.O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC
  result = openDirFd(sp.boundaryReal, createMissing = false)
  if rel.len == 0 or rel == ".":
    return
  for part in rel.split(DirSep):
    if part.len == 0 or part == ".":
      continue
    if part == "..":
      discard posix.close(result)
      return -1
    let next = openAt(result, part.cstring, flags)
    if next < 0:
      discard posix.close(result)
      return -1
    discard posix.close(result)
    result = next

proc parentStillBound(sp: StagedPath): bool =
  if sp.boundaryBase.len == 0:
    return true
  template sameAsHeld(fdNow: cint): bool =
    (var held, current: Stat;
     fstat(sp.dirFd, held) == 0 and
     fstat(fdNow, current) == 0 and
     sameFile(held, current))
  var nowFd = -1.cint
  try:
    nowFd = openParentFromBoundary(sp)
  except CatchableError:
    nowFd = -1
  if nowFd >= 0:
    result = sameAsHeld(nowFd)
    discard posix.close(nowFd)
    if result:
      return
  # Paths under symlinked HOME/root are allowed when their resolved parent is
  # still inside the same boundary and inode as the one already opened.
  try:
    let parent = resolvedParentForWrite(sp.destPath)
    if not insideBase(sp.boundaryReal, parent):
      return false
    nowFd = openDirFd(parent, createMissing = false)
  except CatchableError:
    return false
  if nowFd < 0:
    return false
  result = sameAsHeld(nowFd)
  discard posix.close(nowFd)

proc stillNamed(sp: StagedPath): bool =
  ## Whether the staging name still refers to the file this process created.
  var mine, named: Stat
  fstat(sp.fd, mine) == 0 and
    fstatAt(sp.dirFd, sp.tmpName.cstring, named, AtSymlinkNoFollow) == 0 and
    sameFile(mine, named)

proc destStillNamed(sp: StagedPath): bool =
  ## Whether the destination name still refers to this staged file.
  var mine, named: Stat
  fstat(sp.fd, mine) == 0 and
    fstatAt(sp.dirFd, sp.destName.cstring, named, AtSymlinkNoFollow) == 0 and
    sameFile(mine, named)

proc discardStaged(sp: StagedPath) =
  ## Close the entry's descriptors. A staging file that was not placed is
  ## overwritten through its own descriptor, then unlinked while its name
  ## still refers to it. Unlink alone is not enough; the bytes are the
  ## plaintext.
  if sp.fd >= 0:
    if not sp.placed:
      overwriteFd(sp.fd)
      if stillNamed(sp):
        discard unlinkAt(sp.dirFd, sp.tmpName.cstring, 0)
    discard posix.close(sp.fd)
    sp.fd = -1
  if sp.dirFd >= 0:
    discard posix.close(sp.dirFd)
    sp.dirFd = -1

proc placeStaged(sp: StagedPath, job: Drain) =
  ## Mode 0600, or 0700 for a shebang script, then rename the staging file
  ## over the destination through the descriptor it was created under. One
  ## directory, so a symlink at the destination is replaced, not followed.
  let dest = sp.destPath
  let mode = if job.head == "#!": 0o700.Mode else: 0o600.Mode
  if posix.fchmod(sp.fd, mode) != 0:
    nvRaise(&"FATAL: cannot set the mode of the plaintext for {dest}")
  if not stillNamed(sp):
    nvRaise(&"FATAL: the staging file for {dest} was replaced")
  if not parentStillBound(sp):
    overwriteFd(sp.fd)
    if stillNamed(sp):
      discard unlinkAt(sp.dirFd, sp.tmpName.cstring, 0)
    nvRaise(&"FATAL: destination parent changed while unsealing: {dest}")
  when defined(nimvaultTest):
    if unsealBeforeRenameHook != nil:
      unsealBeforeRenameHook(sp.destPath)
  if renameAt(sp.dirFd, sp.tmpName.cstring, sp.dirFd, sp.destName.cstring) != 0:
    nvRaise(&"FATAL: could not place plaintext at {dest}")
  if not parentStillBound(sp):
    overwriteFd(sp.fd)
    if destStillNamed(sp):
      discard unlinkAt(sp.dirFd, sp.destName.cstring, 0)
    nvRaise(&"FATAL: destination parent changed while unsealing: {dest}")
  sp.placed = true

proc startAll(n: int, start: proc (i: int): Drain {.closure.}): seq[Drain] =
  ## Start `n` decryptions. When one cannot start, those already running are
  ## killed and reaped before the error goes on.
  try:
    for i in 0 ..< n:
      result.add(start(i))
  except CatchableError:
    for j in result.mitems:
      j.p.kill()
    drain(result)
    raise

proc decryptFailure(e: VaultEntry, job: Drain): string =
  ## Why one entry's decryption is refused, or "".
  if job.code != 0:
    return &"FATAL: failed to unseal {e.path}\n{job.err.strip}"
  if job.writeErr != 0:
    return &"FATAL: failed to unseal {e.path}\n  cannot write the staging " &
           "file: " & osErrorMsg(OSErrorCode(job.writeErr))
  ""

proc inBandProblem(e: VaultEntry, status: string, requireSig: bool,
                   signers: seq[string]): string =
  ## Why the signature inside a direct gpg blob is refused, or "". A bad
  ## signature is fatal with --allow-unsigned as without it, and so is a
  ## good one from a key the config does not name.
  if gpgStatusHas(status, "BADSIG") or gpgStatusHas(status, "ERRSIG"):
    return &"FATAL: bad signature on blob for {e.path}\n" &
           "  The vault may have been tampered with."
  if requireSig and not gpgStatusHas(status, "GOODSIG"):
    return &"FATAL: missing signature on blob for {e.path}\n" &
           "  Pass --allow-unsigned to accept unsigned vaults."
  if requireSig or gpgStatusHas(status, "GOODSIG") or
     validSigners(status).len > 0:
    return gpgSignerProblem(status, e.path, signers)
  ""

proc gitignorePattern(rel: string): string =
  ## A gitignore line for this path alone. A leading `#` is a comment, a
  ## leading `!` is a negation, and `*` is a glob, so the written line is
  ## anchored and those characters are escaped.
  result = "/"
  for c in rel:
    if c in {'*', '?', '[', '\\'}:
      result.add('\\')
    result.add(c)
  if result.len > 1 and result[^1] == ' ':
    result = result[0 ..< ^1] & "\\ "

proc toAbs(cfg: GpgConfig, path: string): string =
  ## Resolve a user-supplied path the way `add`, `rm` and `get` already do, so
  ## every command accepts the same spellings of the same file.
  if path.isAbsolute: path
  elif path.startsWith("~/"): expandHome(path)
  elif cfg.root.len > 0: cfg.root / path
  else: expandHome(path)

proc selectEntries(cfg: GpgConfig, entries: seq[VaultEntry],
                   only: seq[string]): seq[VaultEntry] =
  ## Narrow the manifest to the entries the caller named. A selector matches a
  ## single entry by path, or every entry beneath it when it names a directory.
  ##
  ## A selector that matches nothing is an error rather than a quiet no-op. The
  ## caller asked for something specific; unsealing zero files and reporting
  ## success would look identical to having done the work.
  for sel in only:
    let abs = toAbs(cfg, sel)
    let prefix = abs & "/"
    var matched = 0
    for e in entries:
      let resolved = resolvePath(cfg, e.path)
      if resolved == abs or resolved.startsWith(prefix):
        if not result.anyIt(it.id == e.id):
          result.add(e)
        inc matched
    if matched == 0:
      nvRaise(&"Not in vault: {sel}")

proc selectSealEntries(cfg: GpgConfig, entries: seq[VaultEntry],
                       only: seq[string]): seq[VaultEntry] =
  ## Seal selectors name exact tracked files, never directory subtrees.
  ## Resolve all selectors before reading plaintext or replacing any blob.
  var trackedPaths = initHashSet[string]()
  for entry in entries:
    let path = normalizedPath(absolutePath(resolvePath(cfg, entry.path)))
    if path in trackedPaths:
      nvRaise(&"FATAL: ambiguous vault path: {path}")
    trackedPaths.incl(path)
  for sel in only:
    if sel.len == 0:
      nvRaise("FATAL: seal requires a non-empty file path")
    let abs = normalizedPath(absolutePath(toAbs(cfg, sel)))
    var matches: seq[VaultEntry] = @[]
    for e in entries:
      if normalizedPath(absolutePath(resolvePath(cfg, e.path))) == abs:
        matches.add(e)
    if matches.len == 0:
      nvRaise(&"Not in vault: {sel} (seal accepts exact file paths)")
    if matches.len != 1:
      nvRaise(&"FATAL: ambiguous vault path: {sel}")
    let entry = matches[0]
    if not isPathSafe(cfg, entry.path):
      nvRaise(&"FATAL: unsafe path in manifest: {entry.path}")
    if not result.anyIt(it.id == entry.id):
      result.add(entry)

proc persistDeks(repo: string, cfg: GpgConfig, deks: DekTable,
                 entries: seq[VaultEntry]) =
  ## Settle where the data keys live once the records are written.
  ##
  ## A vault with split records keeps each key in its entry's record, so the
  ## grouped key files are retired here and none is written: one such file is
  ## a single ciphertext over every key of its group, and rewriting it for
  ## one changed entry stored the whole group again. A vault that still has a
  ## combined manifest has nowhere else to keep them, and gets the key files,
  ## grouped the way the current wrap rules say. Callers pass the entry list
  ## they persisted so a removed id is not written back into the default
  ## group.
  if hasSplitEntries(repo):
    discard retireKeyFiles(repo, cfg)
    return
  var live: DekTable
  var groupOf = initTable[string, string]()
  var recipsOf = initTable[string, seq[string]]()
  for e in entries:
    if deks.hasKey(e.id):
      live[e.id] = deks[e.id]
    let recips = recipientsFor(cfg, e.path)
    let gid = groupId(recips)
    groupOf[e.id] = gid
    recipsOf[gid] = recips
  if live.len == 0:
    # Only drop key files this identity can open. Unread wrap-group
    # files belong to another machine.
    for path in keyFiles(repo, cfg):
      try:
        discard decryptToString(cfg, path, false)
        removeFile(path)
      except CatchableError:
        discard
    return
  saveDeksGrouped(repo, cfg, live, groupOf, recipsOf)

proc trackGitignore(repo, absPath, storedPath: string, cfg: GpgConfig,
                    noGitignore: bool) =
  var gitPath = storedPath
  if gitPath.startsWith("~/") or isAbsolute(gitPath):
    try:
      gitPath = relativePath(absPath, repo)
    except ValueError:
      gitPath = absPath.extractFilename
  if gitPath.startsWith(".."):
    gitPath = absPath.extractFilename
  let checkPath = gitPath
  let (_, lsCode) = execCmdEx(&"git ls-files --error-unmatch -- {checkPath.quoteShell}",
    workingDir = repo)
  if lsCode == 0:
    stderr.writeLine &"FATAL: {storedPath} is already tracked by git"
    nvRaise(&"  Run 'git rm --cached -- {checkPath.quoteShell}' to untrack it first.")
  let (_, gitCheckCode) = execCmdEx(&"git check-ignore -q -- {checkPath.quoteShell}",
    workingDir = repo)
  if gitCheckCode != 0:
    if noGitignore:
      stderr.writeLine &"WARNING: {storedPath} is NOT gitignored"
    else:
      let gitignorePath = repo / ".gitignore"
      var f: File
      if open(f, gitignorePath, fmAppend):
        f.writeLine(gitignorePattern(gitPath))
        f.close()
        stderr.writeLine &"Added {gitPath} to .gitignore"
      else:
        stderr.writeLine &"WARNING: {storedPath} is NOT gitignored -- could not write .gitignore"

proc addOneFile(repo, absPath: string, cfg: GpgConfig, noGitignore: bool,
                entries: var seq[VaultEntry], deks: var DekTable) =
  ## Encrypt one file under a fresh data key and append the entry. Shared by
  ## `add` and `addDir` so a new file in a sealed vault is v6 from the start.
  for e in entries:
    if resolvePath(cfg, e.path) == absPath:
      nvRaise(&"Already in vault: {storePath(cfg, absPath, repo)}")
  if symlinkExists(absPath):
    nvRaise(&"FATAL: refusing symlink: {absPath}")
  if not fileExists(absPath):
    nvRaise(&"FATAL: file not found: {absPath}")
  assertResolvedWithinBoundary(cfg, absPath)
  let storedPath = storePath(cfg, absPath, repo)
  assertStoreable(storedPath)
  assertStoreable(absPath)
  # Fail a wrap rule that names nobody before gitignore or ciphertext exist.
  discard recipientsFor(cfg, storedPath)
  trackGitignore(repo, absPath, storedPath, cfg, noGitignore)
  let id = genId()
  let outPath = crypto.blobPath(repo, cfg, id)
  let key = newDek(cfg)
  encryptWithDek(cfg, key, absPath, outPath)
  let blobHash = sha256sum(outPath)
  deks[id] = key
  entries.add((id, storedPath, blobHash, ekFile, sha256sum(absPath)))
  noteBlob(repo, id, blobHash)
  nvEcho(&"  {storedPath}")

proc addPublicFile(repo, absPath: string, cfg: GpgConfig, noGitignore: bool,
                   announce: bool) =
  ## Append one entry without decrypting the manifest and without a secret key.
  ## The blob is symmetric under a fresh data key. The path and the data key
  ## live in `.vault/a/<id>`, encrypted to the wrap-rule recipients. Existing
  ## records and key files are not opened and not rewritten.
  if symlinkExists(absPath):
    nvRaise(&"FATAL: refusing symlink: {absPath}")
  if not fileExists(absPath):
    nvRaise(&"FATAL: file not found: {absPath}")
  assertResolvedWithinBoundary(cfg, absPath)
  let storedPath = storePath(cfg, absPath, repo)
  assertStoreable(storedPath)
  assertStoreable(absPath)
  if not isPathSafe(cfg, storedPath):
    nvRaise(&"FATAL: refusing path outside the vault root: {absPath}")
  discard recipientsFor(cfg, storedPath)
  if announce:
    banner(&"Adding {storedPath} to vault ...")
  ensureVaultDir(repo)
  trackGitignore(repo, absPath, storedPath, cfg, noGitignore)
  let id = genId()
  let outPath = crypto.blobPath(repo, cfg, id)
  let key = newDek(cfg)
  encryptWithDek(cfg, key, absPath, outPath)
  let blobHash = sha256sum(outPath)
  let entry = (id, storedPath, blobHash, ekFile, sha256sum(absPath))
  saveAppendRecord(repo, cfg, entry, key)
  noteBlob(repo, id, blobHash)
  nvEcho(&"  {storedPath}")
  nvEcho(&"  id:   {id}")
  nvEcho(&"  path: {storedPath}")
  nvEcho(&"  blob: .vault/{id}{cfg.blobExt}")

type BlobSnapshot = object
  path: string
  work: string

proc discardSnapshot(snap: var BlobSnapshot) =
  if snap.work.len == 0:
    return
  discardPrivate(snap.work)
  snap.work = ""
  snap.path = ""

proc assertBlobMatches(repo: string, cfg: GpgConfig, e: VaultEntry,
                       requireSig: bool) =
  let inPath = resolveBlob(repo, cfg, e.id, e.hash)
  if inPath.len == 0:
    if e.hash.len > 0:
      stderr.writeLine &"FATAL: integrity check failed for {e.path}"
      nvRaise("  The vault blob may have been tampered with.")
    nvRaise(&"FATAL: vault blob missing: {crypto.blobPath(repo, cfg, e.id)}")
  if not fileExists(inPath):
    nvRaise(&"FATAL: vault blob missing: {inPath}")
  if e.hash.len > 0:
    let actualHash = sha256sum(inPath)
    if actualHash != e.hash:
      stderr.writeLine &"FATAL: integrity check failed for {e.path}"
      stderr.writeLine &"  Expected: {e.hash}"
      stderr.writeLine &"  Actual:   {actualHash}"
      nvRaise("  The vault blob may have been tampered with.")
  elif requireSig:
    stderr.writeLine &"FATAL: missing blob hash for {e.path} (v1 manifest)"
    nvRaise("  Pass --allow-unsigned to accept unsigned vaults.")

proc snapshotBlob(repo: string, cfg: GpgConfig, e: VaultEntry,
                  requireSig: bool): BlobSnapshot =
  ## Hash and decrypt the same bytes by decrypting a private snapshot.
  assertBlobMatches(repo, cfg, e, requireSig)
  let inPath = resolveBlob(repo, cfg, e.id, e.hash)
  let cipher = readFile(inPath)
  if e.hash.len > 0 and sha256sumBytes(cipher) != e.hash:
    stderr.writeLine &"FATAL: integrity check failed for {e.path}"
    nvRaise("  The vault blob may have been tampered with.")
  result.work = privateWorkDir()
  result.path = result.work / (e.id & cfg.blobExt)
  writeFile(result.path, cipher)
  setFilePermissions(result.path, {fpUserRead, fpUserWrite})

proc deksForEntries(repo: string, cfg: GpgConfig, entries: seq[VaultEntry],
                    verified: DekTable): DekTable =
  ## Data keys from verified records, with keys.* only as a fallback.
  result = verified
  var missing = false
  for e in entries:
    if e.id notin result:
      missing = true
      break
  if not missing:
    return
  let fromKeys = loadDeksFromKeys(repo, cfg)
  for e in entries:
    if e.id notin result and e.id in fromKeys:
      result[e.id] = fromKeys[e.id]

proc warnSkips(skips: seq[AppendSkip]) =
  ## Unsigned fragments are not entries. Say so on the paths that would
  ## otherwise materialise them.
  for s in skips:
    stderr.writeLine("warning: " & s.msg)

proc unseal*(repo: string, cfg: GpgConfig, allowUnsigned = false,
             only: seq[string] = @[]) =
  ## Decrypt tracked entries back to their target paths. With no selector this
  ## restores the whole vault; with one it restores only what was named.
  ##
  ## The selective form exists because all-or-nothing forces the caller to
  ## express any partial restore somewhere else. A machine that should hold a
  ## subset of the vault otherwise has to model that split in whatever tool
  ## sits above this one, which is both duplicated and invisible from here.
  let lk {.used.} = acquire(repo)
  var vlog = readerLog(repo, cfg, allowUnsigned)
  defer: closeLog(repo, cfg, vlog)
  let requireSig = not allowUnsigned
  let meta = loadManifestMeta(repo, verifySig = requireSig, cfg = cfg,
                              checkPresent = true)
  warnSkips(meta.skippedAppends)
  let allEntries = meta.entries
  if meta.unparsed > 0:
    nvRaise(&"FATAL: {meta.unparsed} record(s) open but hold no entry this " &
            "version can read.\n  Refusing to unseal part of the vault; run " &
            "`nimvault check`.")
  if allEntries.len == 0 and meta.unopened > 0:
    nvRaise(&"FATAL: none of the {meta.unopened} record(s) opens with the " &
            "keys on this machine.\n" &
            "  Import the secret key of the recipient or of a wrap group.")
  if allEntries.len == 0:
    nvEcho("vault is empty")
    return
  if meta.unopened > 0:
    stderr.writeLine(&"  could not open {meta.unopened} record(s) with this " &
                     "machine's secret keys")

  let entries = if only.len == 0: allEntries
                else: selectEntries(cfg, allEntries, only)

  if only.len == 0:
    banner("Unsealing vault ...")
  else:
    banner(&"Unsealing {entries.len} of {allEntries.len} entries ...")

  # Verify blob integrity and path safety before any decryption
  for e in entries:
    # Path traversal check
    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      stderr.writeLine &"  Resolved: {normalizedPath(resolvePath(cfg, e.path))}"
      nvRaise("  Possible directory traversal attack.")
    let dest = resolvePath(cfg, e.path)
    assertWritePath(cfg, repo, dest)
    assertBlobMatches(repo, cfg, e, requireSig)

  # Decrypt beside the destination, not under the runtime directory.
  # rename() stays on one filesystem and replaces a symlink at the final
  # path. moveFile's copy fallback follows that symlink when the runtime
  # directory is a different device, which is the usual split between
  # XDG_RUNTIME_DIR and $HOME.
  # The staging file is created 0600 here and gpg or age only writes to a
  # pipe. umask 077 keeps a missing parent directory owner-only as well.
  let batchSize = gpgParallelism()

  # A vault may hold both formats while a migration drains: an entry with a
  # data key is v6, one without is encrypted straight to the recipient. The
  # key file is the discriminator, and it cannot disagree with the blob because
  # a key is only ever written by the encryption that used it.
  let deks = deksForEntries(repo, cfg, allEntries, meta.deks)
  var enveloped, direct: seq[VaultEntry]
  for e in entries:
    if deks.hasKey(e.id): enveloped.add(e) else: direct.add(e)

  # A direct gpg blob signs its plaintext inside the ciphertext, so reading
  # the signature means decrypting. Do that first with the output discarded:
  # nothing is written until every signature has passed. age blobs and v6
  # enveloped blobs carry none; the signed record and the digest checked
  # above vouch for them.
  let inBand = cfg.signaturesInBand and direct.len > 0
  let signers = if inBand: vaultSigners(cfg) else: @[]
  if inBand:
    for first in countup(0, direct.high, batchSize):
      let batch = direct[first .. min(first + batchSize - 1, direct.high)]
      var snaps: seq[BlobSnapshot] = @[]
      try:
        var jobs = startAll(batch.len, proc (i: int): Drain =
          var snap = snapshotBlob(repo, cfg, batch[i], requireSig)
          snaps.add(snap)
          Drain(p: decryptStream(cfg, snap.path), outFd: -1))
        drain(jobs)
        for k, e in batch:
          var problem = decryptFailure(e, jobs[k])
          if problem.len == 0:
            problem = inBandProblem(e, jobs[k].err, requireSig, signers)
          if problem.len > 0:
            nvRaise(problem)
      finally:
        for snap in snaps.mitems:
          discardSnapshot(snap)

  # Then each entry is staged, decrypted, checked and placed before the next
  # is staged (direct blobs a batch at a time), so the descriptors held do not
  # grow with the vault. A failure here stops the run; what was already
  # placed passed every check above.
  var placed = 0
  template refuse(problem: string) =
    nvRaise(if placed == 0: problem
            else: problem & &"\n  {placed} of {entries.len} file(s) were " &
                  "restored before this one.")

  withPrivateUmask:
    for e in enveloped:
      let sp = stageBeside(resolvePath(cfg, e.path), cfg)
      var work = ""
      var snap: BlobSnapshot
      try:
        snap = snapshotBlob(repo, cfg, e, requireSig)
        var jobs = @[Drain(p: decryptWithDekStream(cfg, deks[e.id], snap.path, work),
                           outFd: sp.fd)]
        drain(jobs)
        let problem = decryptFailure(e, jobs[0])
        if problem.len > 0:
          refuse(problem)
        assertBlobMatches(repo, cfg, e, requireSig)
        placeStaged(sp, jobs[0])
      finally:
        discardStaged(sp)
        discardSnapshot(snap)
        discardPrivate(work)
      inc placed
      nvEcho(&"  {e.path}")

    for first in countup(0, direct.high, batchSize):
      let batch = direct[first .. min(first + batchSize - 1, direct.high)]
      var sps: seq[StagedPath] = @[]
      var snaps: seq[BlobSnapshot] = @[]
      try:
        for e in batch:
          sps.add(stageBeside(resolvePath(cfg, e.path), cfg))
        var jobs = startAll(batch.len, proc (i: int): Drain =
          var snap = snapshotBlob(repo, cfg, batch[i], requireSig)
          snaps.add(snap)
          Drain(p: decryptStream(cfg, snap.path),
                outFd: sps[i].fd))
        drain(jobs)
        for k, e in batch:
          var problem = decryptFailure(e, jobs[k])
          if problem.len == 0 and inBand:
            problem = inBandProblem(e, jobs[k].err, requireSig, signers)
          if problem.len > 0:
            refuse(problem)
        for e in batch:
          assertBlobMatches(repo, cfg, e, requireSig)
        for k, e in batch:
          placeStaged(sps[k], jobs[k])
          inc placed
          nvEcho(&"  {e.path}")
      finally:
        for sp in sps:
          discardStaged(sp)
        for snap in snaps.mitems:
          discardSnapshot(snap)

  nvEcho(&"\nUnsealed {entries.len} file(s).")

proc pendingId(path: string): string =
  let name = path.extractFilename
  if name.endsWith(".gpg.pending"):
    return name[0 ..< (name.len - ".gpg.pending".len)]
  if name.endsWith(".age.pending"):
    return name[0 ..< (name.len - ".age.pending".len)]
  name.split('.')[0]

proc discardPendingUnlessRecorded(repo: string, cfg: GpgConfig,
                                  paths: seq[string]) =
  ## Drop pending ciphertext the record does not name. A record that already
  ## names it is the durable copy; the next read promotes the file. When the
  ## records cannot be read, leave every pending file for that read.
  var named = initHashSet[string]()
  var known = true
  try:
    for ent in loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg):
      if ent.hash.len > 0:
        named.incl(ent.id & "\t" & ent.hash)
  except CatchableError:
    known = false
  if not known:
    return
  for pend in paths:
    if not fileExists(pend):
      continue
    let key = pendingId(pend) & "\t" & sha256sum(pend)
    if key notin named:
      try: removeFile(pend) except CatchableError: discard

proc seal*(repo: string, cfg: GpgConfig, force = false,
           only: seq[string] = @[]) =
  ## Encrypt selected tracked files whose plaintext changed since the last seal.
  ##
  ## Encryption output is not deterministic: GPG and age both draw a fresh
  ## session key per run, so re-encrypting a file nobody edited still produces
  ## a different blob. Sealing unconditionally therefore rewrote every blob in
  ## the repo on every run, and a one-file change arrived as a diff touching
  ## the whole vault. Files are skipped when the plaintext hash, the blob and
  ## the blob's own hash all still agree with the manifest. `force` re-encrypts
  ## regardless.
  ##
  ## A change to the seal key (the recipient, a wrap rule, the signer) does
  ## not re-encrypt a payload that sits under its own data key: such a payload
  ## names no recipient and carries no signature, so only its record is
  ## written again, to the recipients and under the signer the configuration
  ## now names. A payload with no data key has the old recipient inside it,
  ## and a payload the other backend wrote cannot be opened by this one; those
  ## are re-encrypted.
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  if publicKeyOnly(cfg):
    # add already sealed the new fragment. Opening the manifest here would
    # need the secret key this writer does not have, and must not treat
    # ciphertext it cannot open as an empty vault. Path selectors live in
    # that manifest, so a path-limited seal accepts `only` and leaves the
    # records untouched instead of resolving them.
    let n = splitRecordIds(repo).len + appendRecordIds(repo).len
    if n == 0:
      nvEcho("vault is empty")
    elif only.len > 0:
      nvEcho(&"public-key writer; {only.len} selected path(s) left untouched")
    else:
      nvEcho(&"public-key writer; {n} sealed record(s) left untouched")
    return
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  let entries = meta.entries
  let selective = only.len > 0
  let selected = if selective: selectSealEntries(cfg, entries, only)
                 else: entries
  var selectedIds = initHashSet[string]()
  for e in selected:
    selectedIds.incl(e.id)
  if entries.len == 0:
    if splitRecordIds(repo).len > 0 or appendRecordIds(repo).len > 0:
      nvRaise("FATAL: no records this identity can open.\n" &
              "  Refusing to treat the vault as empty (unread wrap groups stay).")
    # Still drop the data keys this identity can open. Returning here
    # used to leave a key file behind for entries that no longer exist.
    for path in keyFiles(repo, cfg):
      try:
        discard decryptToString(cfg, path, false)
        removeFile(path)
      except CatchableError:
        discard
    nvEcho("vault is empty")
    return

  if selective:
    banner(&"Sealing {selected.len} selected entries ...")
  else:
    banner("Sealing vault ...")

  # Verify all selected plaintext files exist before encrypting any of them.
  for e in selected:
    let src = resolvePath(cfg, e.path)
    if not fileExists(src):
      stderr.writeLine &"FATAL: plaintext missing: {src}"
      nvRaise("  Run 'nimvault unseal' first, or 'nimvault rm' to remove the entry.")
    assertReadPath(cfg, repo, src)

  let currentKey = sealKey(cfg)
  # No recorded key means a v4 or older manifest, or a stub that is gone.
  let keyMoved = meta.sealKey.len == 0 or meta.sealKey != currentKey
  if selective and keyMoved:
    nvRaise("FATAL: selected seal requires unchanged recorded encryption settings.\n" &
            "  A vault-wide migration or key rotation requires an explicit full seal.")

  # Format v6: each payload is encrypted under its own data key, and the data
  # key travels in the entry's record, encrypted to the recipients. Adding a
  # machine or rotating a recipient key then rewrites records and leaves every
  # payload alone, instead of re-encrypting the whole vault.
  #
  # A fresh key per re-encryption rather than a reused one: a key that never
  # outlives the bytes it protects is the cheaper thing to reason about.
  var deks = loadDeks(repo, cfg)
  let splitSeal = hasSplitEntries(repo)

  var plainHashes = initTable[string, string]()
  var todo: seq[VaultEntry] = @[]
  var keptIds = initHashSet[string]()
  for e in entries:
    if e.id notin selectedIds:
      keptIds.incl(e.id)
  for e in selected:
    let plainPath = resolvePath(cfg, e.path)
    let ph = sha256sum(plainPath)
    plainHashes[e.id] = ph
    if force or e.contentHash.len == 0 or e.contentHash != ph:
      todo.add(e)
      continue
    # Plaintext matches. The blob still has to be present and intact, or a
    # deleted or corrupted blob would survive as a skipped entry.
    let blob = resolveBlob(repo, cfg, e.id, e.hash)
    if blob.len == 0 or not fileExists(blob) or
       e.hash.len == 0 or sha256sum(blob) != e.hash:
      todo.add(e)
    elif keyMoved and (not deks.hasKey(e.id) or not blob.endsWith(cfg.blobExt)):
      # The settings moved and this payload depends on them: with no data
      # key the old recipient is inside the blob, and a blob of the other
      # backend is one this backend cannot open.
      todo.add(e)
    else:
      keptIds.incl(e.id)

  # Which recipients may open each entry. With no `wrap` rules every entry
  # lands in one group holding the configured recipient, which is byte for
  # byte the behaviour before groups existed.
  var groupOf = initTable[string, string]()
  var recipsOf = initTable[string, seq[string]]()
  for e in entries:
    let recips = recipientsFor(cfg, e.path)
    let gid = groupId(recips)
    groupOf[e.id] = gid
    recipsOf[gid] = recips

  # New ciphertext goes to `<id>.gpg.pending`. The live blob stays until the
  # record that names the new bytes and the new data key is durable. A crash
  # or a refused record write must not replace the blob the old record still
  # vouches for. `rename` is not `renameOver`: a failed rename must leave the
  # pending file in place once the record names it.
  var pendingHash = initTable[string, string]()
  var pendingPaths: seq[string] = @[]
  var recordsCommitted = false
  try:
    for e in todo:
      let inPath = resolvePath(cfg, e.path)
      let pend = crypto.blobPath(repo, cfg, e.id) & ".pending"
      pendingPaths.add(pend)
      if selective and not splitSeal:
        # Combined records do not carry data keys. Keep the existing
        # encryption mode so every committed state can open its payload.
        let key = deks.getOrDefault(e.id)
        if key.len > 0:
          encryptWithDek(cfg, key, inPath, pend)
        else:
          encryptFileTo(cfg, recipsOf[groupOf[e.id]], inPath, pend)
      else:
        let key = newDek(cfg)
        encryptWithDek(cfg, key, inPath, pend)
        deks[e.id] = key
      pendingHash[e.id] = sha256sum(pend)
      syncPath(pend)
      nvEcho(&"  {e.path}")

    # Drop keys for entries that are gone, so the file does not accumulate the
    # means to read blobs nobody kept.
    var live = initHashSet[string]()
    for e in entries:
      live.incl(e.id)
    var stale: seq[string] = @[]
    for id in deks.keys:
      if not selective and id notin live:
        stale.add(id)
    for id in stale:
      deks.del(id)

    # Blob + plaintext content hashes; v4 manifest enables fast status without GPG
    var hashedEntries: seq[VaultEntry] = @[]
    for e in entries:
      if e.id in keptIds:
        hashedEntries.add(e)
      elif pendingHash.hasKey(e.id):
        hashedEntries.add((e.id, e.path, pendingHash[e.id], e.kind,
                           plainHashes.getOrDefault(e.id)))
      else:
        let blobPath = resolveBlob(repo, cfg, e.id, e.hash)
        hashedEntries.add((e.id, e.path, sha256sum(blobPath), e.kind,
                           plainHashes.getOrDefault(e.id)))

    # The manifest is encrypted and signed, so writing it is itself a rewrite:
    # a seal that changed nothing would still leave one modified file behind and
    # a fresh signature over identical content. Leave it alone when it already
    # says exactly this. The blob-index is plaintext and records the hashes
    # this seal just computed, including a seal that changed no ciphertext.
    for e in hashedEntries:
      if e.hash.len > 0:
        noteBlob(repo, e.id, e.hash)

    if todo.len == 0 and not keyMoved and hashedEntries == entries:
      if selective:
        discard
      elif splitSeal:
        discard retireKeyFiles(repo, cfg)
      elif stale.len > 0:
        saveDeksGrouped(repo, cfg, deks, groupOf, recipsOf)
      if selective:
        nvEcho(&"\nNothing to seal; {selected.len} selected file(s) already current.")
      else:
        nvEcho(&"\nNothing to seal; {entries.len} file(s) already current.")
      return

    if selective and splitSeal:
      saveSplitEntries(repo, cfg, hashedEntries.filterIt(it.id in selectedIds), deks)
    elif selective:
      saveManifest(repo, hashedEntries, cfg, meta.sealKey,
                   envelope = meta.envelope, splitEntries = false)
    else:
      # `rewrap`: the fields of a kept entry are the same, and its record is
      # still sealed to the recipients and the signer of the old settings.
      saveManifest(repo, hashedEntries, cfg, currentKey, envelope = true,
                   knownDeks = deks, haveDeks = true, rewrap = keyMoved)
    recordsCommitted = true
    for e in todo:
      let pend = crypto.blobPath(repo, cfg, e.id) & ".pending"
      let dest = crypto.blobPath(repo, cfg, e.id)
      if fileExists(pend):
        publishPending(pend, dest)
        syncPath(dest)
    if todo.len > 0:
      syncParentDir(crypto.blobPath(repo, cfg, todo[0].id))
    # The records written above carry every data key. A selected seal
    # touches nothing beyond its entries, so a key file an older version
    # left stays as it is until a full seal: the record's key wins over it.
    # A key file is written only for a vault that still has a combined
    # manifest and no records.
    if selective:
      discard
    elif hasSplitEntries(repo):
      discard retireKeyFiles(repo, cfg)
    else:
      saveDeksGrouped(repo, cfg, deks, groupOf, recipsOf)
  except CatchableError:
    if not recordsCommitted:
      discardPendingUnlessRecorded(repo, cfg, pendingPaths)
    raise
  if selective:
    nvEcho(&"\nSealed {todo.len} selected file(s); {entries.len - selected.len} not selected.")
  elif keptIds.len > 0:
    nvEcho(&"\nSealed {todo.len} file(s), {keptIds.len} unchanged.")
    if keyMoved:
      nvEcho(&"Encryption settings changed: {keptIds.len} record(s) wrapped " &
             "again, their payloads left as they were.")
  else:
    nvEcho(&"\nSealed {todo.len} file(s).")

proc add*(repo, path: string, cfg: GpgConfig, noGitignore = false) =
  ## Add a file by its target path.
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  var absPath = if path.isAbsolute:
    path
  elif path.startsWith("~/"):
    expandHome(path)
  elif cfg.root.len > 0:
    cfg.root / path
  else:
    expandHome(path)
  if not absPath.isAbsolute:
    absPath = absolutePath(absPath)
  if not isPathSafe(cfg, storePath(cfg, absPath, repo)):
    nvRaise(&"FATAL: refusing path outside the vault root: {absPath}")

  if not fileExists(absPath):
    if dirExists(absPath):
      nvRaise(&"FATAL: {absPath} is a directory. Use 'nimvault add-dir'.")
    nvRaise(&"FATAL: file not found: {absPath}")

  if publicKeyOnly(cfg):
    addPublicFile(repo, absPath, cfg, noGitignore, announce = true)
    return

  banner(&"Adding {storePath(cfg, absPath, repo)} to vault ...")
  ensureVaultDir(repo)
  var entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var deks = loadDeks(repo, cfg)
  addOneFile(repo, absPath, cfg, noGitignore, entries, deks)
  saveManifestKeep(repo, entries, cfg, envelope = true, knownDeks = deks,
                   haveDeks = true)
  persistDeks(repo, cfg, deks, entries)
  let last = entries[^1]
  nvEcho(&"  id:   {last.id}")
  nvEcho(&"  path: {last.path}")
  nvEcho(&"  blob: .vault/{last.id}{cfg.blobExt}")

proc addDir*(repo, dirPath: string, cfg: GpgConfig, noGitignore = false) =
  ## Add a directory recursively to the vault.
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let absDirPath = if dirPath.isAbsolute:
    dirPath
  elif dirPath.startsWith("~/"):
    expandHome(dirPath)
  elif cfg.root.len > 0:
    cfg.root / dirPath
  else:
    expandHome(dirPath)

  if not dirExists(absDirPath):
    nvRaise(&"FATAL: directory not found: {absDirPath}")

  # Collect all files in the directory tree (recursive)
  var filesToAdd: seq[string] = @[]

  proc walkDirRecursive(dir: string) =
    for kind, path in walkDir(dir, relative = false):
      case kind
      of pcFile:
        filesToAdd.add(path)
      of pcDir:
        walkDirRecursive(path)
      of pcLinkToFile, pcLinkToDir:
        nvRaise(&"FATAL: refusing symlink in add-dir: {path}")

  walkDirRecursive(absDirPath)

  if filesToAdd.len == 0:
    nvRaise(&"FATAL: directory is empty: {absDirPath}")

  if publicKeyOnly(cfg):
    banner(&"Adding directory {dirPath} ({filesToAdd.len} files) to vault ...")
    ensureVaultDir(repo)
    for filePath in filesToAdd:
      addPublicFile(repo, filePath, cfg, noGitignore, announce = false)
    nvEcho(&"\nAdded {filesToAdd.len} file(s) from directory.")
    return

  banner(&"Adding directory {dirPath} ({filesToAdd.len} files) to vault ...")
  ensureVaultDir(repo)

  var entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var deks = loadDeks(repo, cfg)
  for filePath in filesToAdd:
    addOneFile(repo, filePath, cfg, noGitignore, entries, deks)

  saveManifestKeep(repo, entries, cfg, envelope = true, knownDeks = deks,
                   haveDeks = true)
  persistDeks(repo, cfg, deks, entries)
  nvEcho(&"\nAdded {filesToAdd.len} file(s) from directory.")

proc remove*(repo, path: string, cfg: GpgConfig) =
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let absPath = if path.isAbsolute:
    path
  elif path.startsWith("~/"):
    expandHome(path)
  elif cfg.root.len > 0:
    cfg.root / path
  else:
    expandHome(path)

  var entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var found = false
  var newEntries: seq[VaultEntry] = @[]
  var deks = loadDeks(repo, cfg)
  var droppedId = ""
  for e in entries:
    if resolvePath(cfg, e.path) == absPath:
      found = true
      droppedId = e.id
      let blobPath = findBlob(repo, cfg, e.id)
      if fileExists(blobPath):
        removeFile(blobPath)
        nvEcho(&"  Removed .vault/{e.id}{cfg.blobExt}")
      let pend = crypto.blobPath(repo, cfg, e.id) & ".pending"
      if fileExists(pend):
        removeFile(pend)
      deks.del(e.id)
      nvEcho(&"  Removed manifest entry: {e.path}")
    else:
      newEntries.add(e)

  if not found:
    nvRaise(&"Not in vault: {path}")

  saveManifestKeep(repo, newEntries, cfg, knownDeks = deks, haveDeks = true)
  dropEntryRecord(repo, cfg, droppedId)
  dropAppendRecord(repo, cfg, droppedId)
  forgetBlob(repo, droppedId)
  persistDeks(repo, cfg, deks, newEntries)
  nvEcho("  (local plaintext file NOT deleted)")

proc get*(repo, path: string, cfg: GpgConfig, allowUnsigned = false): string =
  ## Decrypt one tracked entry and return its plaintext. Nothing is written to
  ## disk and nothing else in the vault is touched.
  ##
  ## `unseal` is all-or-nothing and materialises every entry, which is the wrong
  ## shape for a caller that wants one credential: a forced-command SSH gate
  ## serving a single allowlisted secret, a service reading one token at start
  ## up. Without this those callers shell out to gpg against the blobs directly,
  ## which works but puts secrets outside anything `list`, `status` or `scan`
  ## can see.
  ##
  ## The same checks `unseal` performs still apply. A caller asking for one
  ## entry has no less need of a path-safety check and an integrity check than
  ## one asking for all of them.
  ##
  ## Holds the vault lock: `resolveBlob` may rename a pending blob over the
  ## live one, which a seal in progress may be publishing too.
  let lk {.used.} = acquire(repo)
  var vlog = readerLog(repo, cfg, allowUnsigned)
  defer: closeLog(repo, cfg, vlog)
  let requireSig = not allowUnsigned
  let meta = loadManifestMeta(repo, verifySig = requireSig, cfg = cfg,
                              checkPresent = true)
  warnSkips(meta.skippedAppends)
  let entries = meta.entries
  let deks = deksForEntries(repo, cfg, entries, meta.deks)

  let absPath = if path.isAbsolute:
    path
  elif path.startsWith("~/"):
    expandHome(path)
  elif cfg.root.len > 0:
    cfg.root / path
  else:
    expandHome(path)

  for e in entries:
    if resolvePath(cfg, e.path) != absPath:
      continue

    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      nvRaise("  Possible directory traversal attack.")

    var snap = snapshotBlob(repo, cfg, e, requireSig)
    try:
      for ch in e.id:
        if ch notin {'0'..'9', 'a'..'f', 'A'..'F'}:
          nvRaise(&"FATAL: malformed entry id: {e.id}")
      if deks.hasKey(e.id):
        # v6: no in-band signature to verify, exactly as for age. Authenticity
        # came from the signed manifest and the digest checked in snapshotBlob.
        # Decrypt to memory. A file under the runtime directory is plaintext
        # another uid can read for as long as the process is decrypting.
        let plain = decryptWithDekToString(cfg, deks[e.id], snap.path)
        assertBlobMatches(repo, cfg, e, requireSig)
        return plain
      let plain = decryptToString(cfg, snap.path, verifySig = requireSig,
                                  checkPresent = true)
      assertBlobMatches(repo, cfg, e, requireSig)
      return plain
    finally:
      discardSnapshot(snap)

  for s in meta.skippedAppends:
    if s.path.len > 0 and resolvePath(cfg, s.path) == absPath:
      nvRaise(&"Not in vault: {path}\n  {s.msg}")
  nvRaise(&"Not in vault: {path}")

proc renameAt(src, dest: cstring): cint {.importc: "rename", header: "<stdio.h>".}

proc safeMovePath(oldAbs, newAbs: string) =
  ## Move without `moveFile`'s cross-device copy-through-symlink fallback.
  if symlinkExists(oldAbs):
    nvRaise(&"FATAL: refusing source symlink: {oldAbs}")
  if symlinkExists(newAbs):
    nvRaise(&"FATAL: refusing destination symlink: {newAbs}")
  createDir(newAbs.parentDir)
  if renameAt(oldAbs.cstring, newAbs.cstring) == 0:
    return
  if posix.errno != posix.EXDEV:
    nvRaise(&"FATAL: could not move {oldAbs} -> {newAbs}")
  # `copyFile` creates the copy with the process umask, which left a 0600
  # secret 0644. Create it owner-only, then give it the source's mode.
  let tmp = newAbs.parentDir / (".nimvault-mv-" & genId() & ".tmp")
  try:
    withPrivateUmask:
      copyFile(oldAbs, tmp)
    setFilePermissions(tmp, getFilePermissions(oldAbs))
  except CatchableError:
    shredFile(tmp)
    raise
  renameOver(tmp, newAbs)
  shredFile(oldAbs)

proc move*(repo, oldPath, newPath: string, cfg: GpgConfig) =
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let oldAbs = if oldPath.isAbsolute:
    oldPath
  elif oldPath.startsWith("~/"):
    expandHome(oldPath)
  elif cfg.root.len > 0:
    cfg.root / oldPath
  else:
    expandHome(oldPath)

  let newAbs = if newPath.isAbsolute:
    newPath
  elif newPath.startsWith("~/"):
    expandHome(newPath)
  elif cfg.root.len > 0:
    cfg.root / newPath
  else:
    expandHome(newPath)

  # `rename` follows a directory symlink above the source as readily as one
  # above the destination, and would move a file from outside the root.
  assertAncestorsContained(cfg, repo, oldAbs, "move")
  let newStored = storePath(cfg, newAbs, repo)
  if not isPathSafe(cfg, newStored):
    nvRaise(&"FATAL: refusing path outside the vault root: {newAbs}")
  assertStoreable(newStored)
  assertStoreable(newAbs)
  assertWritePath(cfg, repo, newAbs)
  if symlinkExists(newAbs):
    nvRaise(&"FATAL: refusing destination symlink: {newAbs}")

  var entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var found = false
  for e in entries.mitems:
    if resolvePath(cfg, e.path) == oldAbs:
      found = true
      if fileExists(oldAbs) or symlinkExists(oldAbs):
        safeMovePath(oldAbs, newAbs)
        nvEcho(&"  Moved {e.path} -> {newStored}")
      elif fileExists(newAbs):
        nvEcho(&"  File already at {newStored}")
      else:
        nvRaise(&"FATAL: file not found at {oldAbs} or {newAbs}")
      e.path = newStored
      break

  if not found:
    nvRaise(&"Not in vault: {oldPath}")

  let deks = loadDeks(repo, cfg)
  saveManifestKeep(repo, entries, cfg, knownDeks = deks, haveDeks = true)
  persistDeks(repo, cfg, deks, entries)
  nvEcho(&"  Updated manifest (blob unchanged)")

proc listReport*(repo: string, cfg: GpgConfig): string =
  ## Library-friendly list (no terminal styling). Used by CLI and C ABI.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  if entries.len == 0:
    return "vault is empty\n"
  for e in entries:
    result.add &"  {e.id}  {e.path}\n"

proc list*(repo: string, cfg: GpgConfig) =
  stdout.write listReport(repo, cfg)

const BinaryExts = [
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
  ".pdf", ".epub", ".mobi",
  ".gz", ".zip", ".tar", ".bz2", ".xz", ".7z", ".zst",
  ".so", ".dylib", ".dll", ".o", ".a", ".bin", ".exe", ".rlib", ".wasm", ".elf",
  ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".m4a", ".webm", ".mov", ".avi",
  ".ttf", ".otf", ".woff", ".woff2", ".eot",
  ".sqlite", ".sqlite3", ".db", ".gpg", ".age",
]

const AlwaysSkipDirs = [
  ".git", ".vault", ".cache", ".tmpclaude", ".pixi", ".venv", "venv",
  "target", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache",
  ".pytest_cache", ".tox", "build", "dist",
]

# Claude Code / Codex runtime state. These names are common in a repository
# (`tmp`, `log`, `projects`), so they only match under the tool's own directory.
const AgentStateDirs = [
  "projects", "cache", "plugins", "sessions", "file-history", "backups",
  "tasks", "plans", "teams", "todos", "debug", "downloads", "telemetry",
  "paste-cache", "session-env", "shell-snapshots", "shell_snapshots",
  "memories", "log", "logs", "tmp", ".tmp",
]

const SkipFileNames = [
  # Claude Code's own OAuth token file; it is managed natively and not a
  # vault target.
  ".credentials.json",
]

type SecretHit = tuple[file, rule: string, line: int, bytes: int]

const
  Alnum = {'A'..'Z', 'a'..'z', '0'..'9'}
  AlnumDash = Alnum + {'-'}
  AlnumDashUnder = Alnum + {'-', '_'}
  AlnumUnder = Alnum + {'_'}
  HexDash = {'0'..'9', 'a'..'f', '-'}
  UpperDigit = {'A'..'Z', '0'..'9'}
  # More specific prefixes first, so an Anthropic key wins against `sk-`.
  SecretRules = [
    "anthropic-api-key",
    "context7-api-key",
    "openai-api-key",
    "github-pat",
    "gitlab-pat",
    "slack-token",
    "aws-access-key",
    "ssh-private-key",
  ]

proc hasToken(line, prefix: string, allowed: set[char], minLen: int): bool =
  ## `prefix` followed by at least `minLen` characters from `allowed`,
  ## anywhere on the line. A short run does not hide a later one.
  var start = 0
  while start < line.len:
    let j = line.find(prefix, start)
    if j < 0:
      return false
    var n = 0
    var k = j + prefix.len
    while k < line.len and line[k] in allowed:
      inc n
      inc k
    if n >= minLen:
      return true
    start = j + 1
  false

proc hasAnyToken(line: string, prefixes: openArray[string], allowed: set[char],
                 minLen: int): bool =
  for prefix in prefixes:
    if hasToken(line, prefix, allowed, minLen):
      return true
  false

proc hasSshPrivateKey(line: string): bool =
  ## `-----BEGIN [A-Z ]*PRIVATE KEY-----` anywhere on the line.
  const
    beginMark = "-----BEGIN "
    endMark = "PRIVATE KEY-----"
  var start = 0
  while start < line.len:
    let j = line.find(beginMark, start)
    if j < 0:
      return false
    var p = j + beginMark.len
    while true:
      if p + endMark.len <= line.len and
         line[p ..< p + endMark.len] == endMark:
        return true
      if p >= line.len or line[p] notin {'A'..'Z', ' '}:
        break
      inc p
    start = j + 1
  false

proc ruleMatches(name, line: string): bool =
  case name
  of "anthropic-api-key":
    hasToken(line, "sk-ant-", AlnumDashUnder, 24)
  of "context7-api-key":
    hasToken(line, "ctx7sk-", HexDash, 20)
  of "openai-api-key":
    hasToken(line, "sk-", Alnum, 20)
  of "github-pat":
    hasAnyToken(line, ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], Alnum, 20) or
      hasToken(line, "github_pat_", AlnumUnder, 20)
  of "gitlab-pat":
    hasToken(line, "glpat-", AlnumDashUnder, 20)
  of "slack-token":
    hasAnyToken(line, ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"],
                AlnumDash, 10)
  of "aws-access-key":
    hasAnyToken(line, ["AKIA", "ASIA"], UpperDigit, 16)
  of "ssh-private-key":
    hasSshPrivateKey(line)
  else:
    false

when defined(nimvaultTest):
  proc matchSecretRule*(line: string): string =
    ## First secret-scan rule that matches `line`, or empty.
    for name in SecretRules:
      if ruleMatches(name, line):
        return name

proc componentSkipped(path: string): bool =
  ## Dependency and tool directories. A repository directory named `tmp` is
  ## not skipped: that name is only special under `.claude` or `.codex`.
  var prev = ""
  for part in path.split(DirSep):
    if part.len == 0: continue
    if part in AlwaysSkipDirs: return true
    if prev in [".claude", ".codex"] and part in AgentStateDirs: return true
    prev = part
  false

proc isBinaryExt(path: string): bool =
  let ext = splitFile(path).ext.toLowerAscii
  for b in BinaryExts:
    if ext == b: return true
  false

proc isSkippedFile(path: string): bool =
  let base = lastPathPart(path)
  for s in SkipFileNames:
    if base == s: return true
  false

proc scanText(label, content: string, nbytes: int): seq[SecretHit] =
  var lineNo = 0
  for line in content.splitLines:
    inc lineNo
    # Short-circuit on extremely long lines (minified JS, base64 blobs)
    if line.len > 2000: continue
    for name in SecretRules:
      if ruleMatches(name, line):
        result.add((label, name, lineNo, nbytes))
        break  # one hit per line is enough

proc scanFile(path: string): seq[SecretHit] =
  if not fileExists(path): return
  let nbytes = int(getFileSize(path))
  if nbytes > 2_000_000: return  # skip very large files
  var content: string
  try:
    content = readFile(path)
  except IOError:
    return
  result = scanText(path, content, nbytes)

proc canonicalPath(path: string): string =
  ## `path` with the symlinks in its directories resolved, so a vaulted file
  ## and the same file named through another spelling of a directory match.
  let abs = normalizedPath(absolutePath(path))
  try:
    resolvedParentForWrite(abs) / abs.extractFilename
  except CatchableError:
    abs

proc loadVaulted(repo: string, cfg: GpgConfig): HashSet[string] =
  ## Absolute paths of vaulted files, as written and resolved. The worktree
  ## walk skips these, so the records are verified: an unsigned record would
  ## otherwise choose which files go unscanned. The stored path itself is not
  ## added. Relative to another root it names a different file in this tree.
  result = initHashSet[string]()
  if repo.len == 0:
    return
  for e in loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg):
    let abs = normalizedPath(resolvePath(cfg, e.path))
    result.incl(abs)
    result.incl(canonicalPath(abs))

proc isVaulted(vaulted: HashSet[string], path: string): bool =
  normalizedPath(path) in vaulted or canonicalPath(path) in vaulted

proc scan*(repo: string, target: string, cfg: GpgConfig) =
  ## Walk `target` (file or dir) and flag any file containing a secret
  ## pattern that is NOT already in the vault.
  let abs = if target.isAbsolute: target
            elif target.startsWith("~/"): expandHome(target)
            elif target.len == 0: repo
            else: absolutePath(target)

  if not fileExists(abs) and not dirExists(abs):
    nvRaise(&"FATAL: not a file or directory: {abs}")

  let vaulted = loadVaulted(repo, cfg)

  var files: seq[string]
  if fileExists(abs):
    files.add(abs)
  else:
    for path in walkDirRec(abs, yieldFilter = {pcFile},
                           skipSpecial = true, relative = false):
      if componentSkipped(path): continue
      files.add(path)

  var hits: seq[SecretHit]
  var scanned = 0
  for f in files:
    if componentSkipped(f): continue
    if isVaulted(vaulted, f): continue
    if isBinaryExt(f): continue
    if isSkippedFile(f): continue
    inc scanned
    hits.add(scanFile(f))

  if hits.len == 0:
    if not nvQuiet:
      echo &"scanned {scanned} file(s); no unvaulted secrets found"
    else:
      nvRaise(&"scanned {scanned} file(s); no unvaulted secrets found")
    return

  if not nvQuiet:
    banner(&"Unvaulted secrets found ({hits.len})")
    for h in hits:
      styledEcho fgRed, &"  [{h.rule}] {h.file}:{h.line} bytes={h.bytes}"
    echo &"\nscanned {scanned} file(s); {hits.len} potential secret(s) in {hits.len} line(s)."
    echo "Fix: nimvault add <file> && nimvault seal, OR rotate+replace the literal."
  var report = &"Unvaulted secrets found ({hits.len})\n"
  for h in hits:
    report.add &"  [{h.rule}] {h.file}:{h.line} bytes={h.bytes}\n"
  report.add &"\nscanned {scanned} file(s); {hits.len} potential secret(s).\n"
  report.add "Fix: nimvault add <file> && nimvault seal, OR rotate+replace the literal."
  nvRaise(report)

proc reportHits(hits: seq[SecretHit], scanned: int) =
  if hits.len == 0:
    if not nvQuiet:
      echo &"scanned {scanned} file(s); no unvaulted secrets found"
    else:
      nvRaise(&"scanned {scanned} file(s); no unvaulted secrets found")
    return
  if not nvQuiet:
    banner(&"Unvaulted secrets found ({hits.len})")
    for h in hits:
      styledEcho fgRed, &"  [{h.rule}] {h.file}:{h.line} bytes={h.bytes}"
    echo &"\nscanned {scanned} file(s); {hits.len} potential secret(s) in {hits.len} line(s)."
    echo "Fix: nimvault add <file> && nimvault seal, OR rotate+replace the literal."
  var report = &"Unvaulted secrets found ({hits.len})\n"
  for h in hits:
    report.add &"  [{h.rule}] {h.file}:{h.line} bytes={h.bytes}\n"
  report.add &"\nscanned {scanned} file(s); {hits.len} potential secret(s).\n"
  report.add "Fix: nimvault add <file> && nimvault seal, OR rotate+replace the literal."
  nvRaise(report)

proc gitCapture(repo: string, args: seq[string]): tuple[outp: string, code: int] =
  let p = startProcess("git",
    args = @["-C", repo, "--no-pager"] & args,
    options = {poUsePath})
  result.outp = p.outputStream.readAll()
  discard p.errorStream.readAll()
  result.code = p.waitForExit()
  p.close()

proc gitMust(repo: string, args: seq[string]): string =
  let got = gitCapture(repo, args)
  if got.code != 0:
    nvRaise("FATAL: git " & args.join(" ") & " failed")
  got.outp

proc splitZ(s: string): seq[string] =
  for part in s.split('\0'):
    if part.len > 0:
      result.add(part)

proc isHexSha(s: string): bool =
  if s.len == 0: return false
  for c in s:
    if c notin {'0'..'9', 'a'..'f', 'A'..'F'}:
      return false
  true

proc revCharsOk(rev: string): bool =
  ## A revision reaches git argv. Hex and a single `..` range only, so a
  ## value that looks like an option cannot change what git does.
  if rev.len == 0 or rev[0] == '-' or rev[0] == '.':
    return false
  var dots = 0
  for c in rev:
    if c == '.':
      inc dots
    elif c notin {'0'..'9', 'a'..'f', 'A'..'F'}:
      return false
  dots == 0 or dots == 2

proc remoteNameOk(name: string): bool =
  ## A remote name reaches git as `--remotes=<name>`. Letters, digits and
  ## `._-/` only, so it cannot widen into a glob or another option.
  if name.len == 0 or name[0] in {'-', '.', '/'} or ".." in name:
    return false
  for c in name:
    if c notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '-', '/'}:
      return false
  true

proc commitsIn(gitRepo, rev: string, remote = ""): seq[string] =
  ## Commits in `rev`, oldest first. With `remote`, commits already reachable
  ## from that remote's tracking refs are left out: they were scanned, or
  ## let through, when they were pushed.
  if not revCharsOk(rev):
    nvRaise("FATAL: refusing revision")
  var ends: seq[string]
  if ".." in rev:
    ends = rev.split("..")
    if ends.len != 2 or not isHexSha(ends[0]) or not isHexSha(ends[1]):
      nvRaise("FATAL: refusing revision")
  elif not isHexSha(rev):
    nvRaise("FATAL: refusing revision")
  else:
    ends = @[rev]
  if remote.len > 0 and not remoteNameOk(remote):
    nvRaise(&"FATAL: refusing remote name: {remote}")
  for sha in ends:
    if gitCapture(gitRepo, @["cat-file", "-e", sha & "^{commit}"]).code != 0:
      nvRaise(&"FATAL: commit {sha} is not in this repository.\n" &
              "  The remote has commits this clone has not fetched. Run " &
              "'git fetch', merge or rebase onto them, and push again.")
  var args = @["rev-list", "--reverse", rev]
  if remote.len > 0:
    args.add(@["--not", "--remotes=" & remote])
  let listed = gitMust(gitRepo, args)
  for line in listed.splitLines:
    let s = line.strip()
    if s.len == 0: continue
    if not isHexSha(s):
      nvRaise("FATAL: refusing revision")
    result.add(s)

proc noteHit(hits: var seq[SecretHit], seen: var HashSet[string], hit: SecretHit) =
  let key = hit.file & "\t" & hit.rule & "\t" & $hit.line
  if key in seen: return
  seen.incl(key)
  hits.add(hit)

proc considerGitBlob(gitRepo, rel, spec: string, vaulted: HashSet[string],
                     hits: var seq[SecretHit], seen: var HashSet[string],
                     scanned: var int) =
  ## `spec` is `:<rel>` or `<sha>:<rel>` and goes to git after `--`, so a
  ## name that starts with `-` or holds a newline is still just a name.
  ##
  ## A vaulted path is reported whatever its bytes are. The worktree walk
  ## skips it because unsealed plaintext belongs on disk; in the index or in
  ## a commit it is that plaintext on its way into git history. Its bytes are
  ## still matched against the patterns, so the report names what leaked.
  if rel.len == 0:
    return
  if rel == ".vault" or rel.startsWith(".vault/") or
     rel == ".git" or rel.startsWith(".git/"):
    return
  let abs = normalizedPath(gitRepo / rel)
  let inVault = isVaulted(vaulted, abs)
  if not inVault and isBinaryExt(rel):
    return
  var nbytes = -1
  let sz = gitCapture(gitRepo, @["cat-file", "-s", "--", spec])
  if sz.code == 0:
    try:
      nbytes = parseInt(sz.outp.strip)
    except ValueError:
      discard
  if inVault:
    noteHit(hits, seen, (abs, "vault-plaintext", 1, max(nbytes, 0)))
    inc scanned
  if nbytes < 0 or nbytes > 2_000_000 or isBinaryExt(rel):
    return
  let blob = gitCapture(gitRepo, @["cat-file", "blob", "--", spec])
  if blob.code != 0 or '\0' in blob.outp:
    return
  if not inVault:
    inc scanned
  for hit in scanText(abs, blob.outp, nbytes):
    noteHit(hits, seen, hit)

proc scanCached*(repo: string, cfg: GpgConfig, gitRepo: string) =
  ## Scan the index, not the worktree. A staged secret whose worktree copy
  ## was edited back, and a vaulted file forced into the index, are both
  ## invisible to a walk of the working tree.
  if gitRepo.len == 0 or not dirExists(gitRepo):
    nvRaise(&"FATAL: not a git repository: {gitRepo}")
  let vaulted = loadVaulted(repo, cfg)
  let listed = gitMust(gitRepo, @["diff", "--cached", "--name-only",
                                  "--diff-filter=ACMRT", "-z"])
  var hits: seq[SecretHit] = @[]
  var seen = initHashSet[string]()
  var scanned = 0
  for rel in splitZ(listed):
    considerGitBlob(gitRepo, rel, ":" & rel, vaulted, hits, seen, scanned)
  reportHits(hits, scanned)

proc scanRev*(repo: string, cfg: GpgConfig, gitRepo, rev: string,
              remote = "") =
  ## Scan blobs introduced by `rev` (`A..B` or one commit and its ancestors).
  ## The diff of the two tips misses a secret that was added and removed
  ## again inside the range. `remote` drops commits that remote already has.
  if gitRepo.len == 0 or not dirExists(gitRepo):
    nvRaise(&"FATAL: not a git repository: {gitRepo}")
  let vaulted = loadVaulted(repo, cfg)
  var hits: seq[SecretHit] = @[]
  var seen = initHashSet[string]()
  var scanned = 0
  for commit in commitsIn(gitRepo, rev, remote):
    let listed = gitMust(gitRepo, @[
      "diff-tree", "--root", "-m", "-r", "--no-commit-id", "--name-only",
      "--diff-filter=ACMRT", "-z", commit])
    for rel in splitZ(listed):
      considerGitBlob(gitRepo, rel, commit & ":" & rel, vaulted, hits, seen,
                      scanned)
  reportHits(hits, scanned)

proc statusReport*(repo: string, cfg: GpgConfig): string =
  ## Library-friendly status (no colors). Fast path uses contentHash when present.
  ## Holds the vault lock for the pending-blob rename in `resolveBlob`.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  if entries.len == 0:
    return "vault is empty\n"

  result.add "Vault status\n"
  var needDecrypt: seq[VaultEntry] = @[]
  for e in entries:
    let localPath = resolvePath(cfg, e.path)
    let blobPath = resolveBlob(repo, cfg, e.id, e.hash)

    if not fileExists(localPath):
      result.add &"  [missing]   {e.path}\n"
      continue

    if not fileExists(blobPath):
      result.add &"  [no-blob]   {e.path}\n"
      continue

    let localHash = sha256sum(localPath)
    if e.contentHash.len > 0:
      if localHash == e.contentHash:
        result.add &"  [in-sync]   {e.path}\n"
      else:
        result.add &"  [modified]  {e.path}\n"
      continue

    needDecrypt.add(e)

  if needDecrypt.len == 0:
    return

  let batchSize = gpgParallelism()
  let work = privateWorkDir()
  type StRow = tuple[entry: VaultEntry, localHash, tmpPath, status: string, code: int]
  var rows: seq[StRow] = @[]
  try:
    withPrivateUmask:
      for batchStart in countup(0, needDecrypt.high, batchSize):
        let batchEnd = min(batchStart + batchSize - 1, needDecrypt.high)
        var procs: seq[(VaultEntry, string, string, Process)] = @[]
        for i in batchStart .. batchEnd:
          let e = needDecrypt[i]
          let localPath = resolvePath(cfg, e.path)
          let localHash = sha256sum(localPath)
          let blobPath = resolveBlob(repo, cfg, e.id, e.hash)
          let tmpPath = work / e.id
          let p = decryptProcess(cfg, blobPath, tmpPath)
          procs.add((e, localHash, tmpPath, p))
        for (e, localHash, tmpPath, p) in procs:
          discard p.outputStream.readAll()
          let status = p.errorStream.readAll()
          let code = p.waitForExit()
          p.close()
          rows.add((e, localHash, tmpPath, status, code))

    for r in rows:
      if r.code != 0:
        result.add &"  [error]     {r.entry.path}\n"
        continue
      let vaultHash = sha256sum(r.tmpPath)
      if r.localHash == vaultHash:
        result.add &"  [in-sync]   {r.entry.path}\n"
      else:
        result.add &"  [modified]  {r.entry.path}\n"
  finally:
    discardPrivate(work)

proc rotate*(repo: string, cfg: GpgConfig, rekey = false, adopt = false) =
  ## Re-wrap the data keys to the current recipients, or re-encrypt everything.
  ##
  ## These are different operations, and the difference is the reason v6 exists,
  ## so they are separate flags rather than one command that guesses.
  ##
  ## Default: the data-key file is decrypted and written back to whoever
  ## `.vault/config` now names. Every payload is untouched, so adding a machine
  ## costs one small file instead of the whole vault. What that gives is
  ## rotation of the *wrapping*: a recipient key that should no longer open the
  ## vault stops being able to.
  ##
  ## `adopt`: unsigned `.vault/a/` fragments that do not duplicate a signed id
  ## or path are rewritten as signed `.vault/e/` records. Without this flag a
  ## rewrap leaves those fragments unsigned. `seal` does not adopt them either.
  ##
  ## `rekey`: every payload is re-encrypted under a fresh data key. Only that
  ## answers a suspected compromise of a data key or of the plaintext, because
  ## rewrapping leaves the old ciphertext openable by whoever already holds the
  ## old key (Everspaugh et al., CRYPTO 2017,
  ## doi:10.1007/978-3-319-63697-9_4). Churn is the intent, so it deliberately
  ## bypasses the incremental skip.
  if rekey:
    if adopt:
      nvRaise("FATAL: rotate --rekey does not adopt unsigned fragments.\n" &
              "  Run 'nimvault rotate --adopt' first.")
    banner("Rekeying vault ...")
    seal(repo, cfg, force = true)
    nvEcho("Every payload re-encrypted under a fresh data key.")
    return

  banner("Rewrapping data keys ...")
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg,
                              adoptUnsigned = adopt)
  warnSkips(meta.skippedAppends)
  let entries = meta.entries
  if entries.len == 0:
    if splitRecordIds(repo).len > 0:
      nvRaise("FATAL: no records this identity can open.\n" &
              "  Refusing to treat the vault as empty (unread wrap groups stay).")
    if meta.skippedAppends.len > 0:
      nvRaise("FATAL: unsigned append fragments are not in the signed manifest.\n" &
              "  Run 'nimvault rotate --adopt' to sign fragments that do not " &
              "duplicate a signed entry.")
    nvEcho("vault is empty")
    return
  let deks = deksForEntries(repo, cfg, entries, meta.deks)
  if deks.len == 0:
    nvRaise("FATAL: no data keys to rewrap; this vault predates v6.\n" &
            "  Run 'nimvault seal --force' once to move it to v6.")
  saveSplitEntries(repo, cfg, entries, deks, force = true)
  persistDeks(repo, cfg, deks, entries)

  var enveloped = 0
  for e in entries:
    if deks.hasKey(e.id):
      enveloped.inc
  if enveloped == entries.len and meta.unopened == 0:
    # Every record now names the current recipients and signer, so the stub
    # records the seal key that goes with them. Left at the old key, the next
    # seal would wrap every record a second time. With an entry that has no
    # data key the old key stays: that payload still names the old recipient,
    # and the next seal has to see the difference to re-encrypt it.
    saveManifest(repo, entries, cfg, sealKey(cfg), envelope = true,
                 knownDeks = deks, haveDeks = true)
  nvEcho(&"\nRewrapped {deks.len} data key(s); {enveloped} of {entries.len} " &
         "entries are enveloped.")
  if enveloped < entries.len:
    nvEcho("Entries without a data key still carry the recipient inside the " &
           "blob;\n  'nimvault seal --force' migrates them.")

proc orphans*(repo: string, cfg: GpgConfig): seq[string] =
  ## Blob files in `.vault/` that no manifest entry points at.
  ##
  ## Reachable when a mutation is interrupted between writing a blob and
  ## writing the manifest that names it, which the lock makes rarer but does
  ## not remove. An orphan is not merely clutter: it is a readable copy of a
  ## secret that nothing tracks, so nothing will ever rotate or remove it.
  ##
  ## A `.pending` sibling whose hash a record names is the durable ciphertext
  ## of a seal that has not renamed it yet. Removing it would strand the record.
  ## One whose record this identity cannot open is left alone: its hash is
  ## unknown here. `<id>.gpg.tmp` and `<id>.gpg.pending.tmp` are payloads a
  ## killed `add` or `seal` was still writing; no record names them.
  let entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var opened = initHashSet[string]()
  var hashes = initHashSet[string]()
  for e in entries:
    opened.incl(e.id)
    if e.hash.len > 0:
      hashes.incl(e.hash)
  proc hasTmpRecord(id: string): bool =
    let dir = entryDir(repo)
    for ext in [cfg.blobExt, (if cfg.usesAge: ".gpg" else: ".age")]:
      if fileExists(dir / (id & ext & ".tmp")):
        return true
  var live = opened
  let recorded = splitRecordIds(repo)
  for id in recorded:
    live.incl(id)
  for id in appendRecordIds(repo):
    live.incl(id)
  let dir = repo / ".vault"
  if not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if name.endsWith(".tmp"):
      let inner = name[0 ..< name.len - ".tmp".len]
      let blobName = if inner.endsWith(".pending"): inner[0 ..< inner.len - ".pending".len]
                     else: inner
      if (blobName.endsWith(".gpg") or blobName.endsWith(".age")) and
         isHexSha(blobName.rsplit('.', maxsplit = 1)[0]):
        result.add(path)
      continue
    if name.endsWith(".pending"):
      let id = pendingId(path)
      if id in recorded and id notin opened:
        continue
      if hasTmpRecord(id):
        continue
      if sha256sum(path) notin hashes:
        result.add(path)
      continue
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    let stem = name.rsplit('.', maxsplit = 1)[0]
    # Everything that is not a blob: the manifest, the key files, signatures.
    if stem == "manifest" or stem == KeysFileStem or
       stem.startsWith(KeysFileStem & "."):
      continue
    if stem notin live:
      result.add(path)

proc isStagedPlaintextName(name: string): bool =
  ## `.nimvault-` + 16 lowercase hex chars + `.tmp`. `mv` writes
  ## `.nimvault-mv-<id>.tmp`, which is a different file and not this one.
  const
    prefix = ".nimvault-"
    suffix = ".tmp"
    hexLen = 16
  if name.len != prefix.len + hexLen + suffix.len:
    return false
  if not name.startsWith(prefix) or not name.endsWith(suffix):
    return false
  for i in prefix.len ..< prefix.len + hexLen:
    if name[i] notin {'0'..'9', 'a'..'f'}:
      return false
  true

when defined(nimvaultTest):
  proc isUnsealStageName*(name: string): bool =
    isStagedPlaintextName(name)

proc stagedPlaintext*(repo: string, cfg: GpgConfig): seq[string] =
  ## `.nimvault-<id>.tmp` files beside the entries this identity can open.
  ## `unseal` decrypts there before it verifies and renames, so a kill in
  ## between leaves plaintext that nothing tracks. Records are verified first:
  ## the directories searched are the ones they name.
  var dirs = initHashSet[string]()
  for e in loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg):
    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      nvRaise("  Possible directory traversal attack.")
    let dest = resolvePath(cfg, e.path)
    assertWritePath(cfg, repo, dest)
    dirs.incl(dest.parentDir)
  for dir in dirs:
    if not dirExists(dir):
      continue
    for kind, path in walkDir(dir):
      if kind == pcFile and isStagedPlaintextName(path.extractFilename):
        result.add(path)

proc gc*(repo: string, cfg: GpgConfig, dryRun = false) =
  ## Remove blobs no manifest entry points at, half-written payloads, and
  ## plaintext a killed `unseal` staged beside its destination. Holding the
  ## vault lock is what makes every one of those a leftover rather than a
  ## write in progress.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let found = orphans(repo, cfg)
  let staged = stagedPlaintext(repo, cfg)
  if found.len == 0 and staged.len == 0:
    nvEcho("no orphan blobs")
    return
  if found.len > 0:
    banner(&"{found.len} orphan blob(s)")
    for path in found:
      nvEcho(&"  {path.extractFilename}")
      if not dryRun:
        removeFile(path)
  if staged.len > 0:
    banner(&"{staged.len} staged plaintext file(s) from an interrupted unseal")
    for path in staged:
      nvEcho(&"  {path}")
      if not dryRun:
        shredFile(path)
  if dryRun:
    nvEcho("\ndry run; nothing removed")
  else:
    syncParentDir(repo / ".vault" / "x")
    nvEcho(&"\nRemoved {found.len} orphan blob(s) and {staged.len} staged file(s).")

type CheckResult* = tuple
  problems: seq[string]
  checked, unopened: int
  added: seq[string]
  changed: seq[string]
  missing: seq[string]
  digestAdded: seq[string]
  digestChanged: seq[string]
  digestMissing: seq[string]
  keyless: bool
  anchor: string

const UnreadableRecords = "no records this identity can open; unread wrap groups remain"

proc finishLists(r: var CheckResult) =
  r.added.sort()
  r.changed.sort()
  r.missing.sort()
  r.digestAdded.sort()
  r.digestChanged.sort()
  r.digestMissing.sort()

proc diffDigests(repo, digests: string, r: var CheckResult) =
  if digests.len == 0:
    return
  if not fileExists(digests):
    r.problems.add(&"digest list not found: {digests}")
    return
  let prev = readDigestFile(digests)
  var now = initTable[string, string]()
  for (rel, hash) in vaultCipherDigests(repo):
    now[rel] = hash
  for rel, hash in now:
    if rel notin prev:
      r.digestAdded.add(rel)
    elif prev[rel] != hash:
      r.digestChanged.add(rel)
  for rel in prev.keys:
    if rel notin now:
      r.digestMissing.add(rel)
  for rel in r.digestAdded:
    r.problems.add(&"digest added {rel}")
  for rel in r.digestChanged:
    r.problems.add(&"digest changed {rel}")
  for rel in r.digestMissing:
    r.problems.add(&"digest missing {rel}")

proc vaultSealedResidue(repo: string, cfg: GpgConfig): bool =
  ## A manifest or data-key file means this vault held sealed entries.
  ## Deleting the blob-index and the records must not look like a fresh init.
  findManifest(repo, cfg).len > 0 or keyFiles(repo, cfg).len > 0

proc noteLogProblems(repo: string, cfg: GpgConfig, log: var VaultLog,
                     failure: string, r: var CheckResult, keyless: bool) =
  ## Compare every file under `.vault/` with the signed vault log, when the
  ## vault has one. `failure` is what loading the log raised: a log that does
  ## not verify, went back or is gone is a problem to report, not a reason to
  ## stop the rest of the check.
  ##
  ## A writer with no secret key leaves unsigned `a/` fragments and their
  ## payloads out of the log. The keyless comparison lets those pass, as the
  ## blob-index did; the keyed check reports them until they are adopted.
  ## Any other file no leaf names is a problem for both.
  if failure.len > 0:
    r.problems.add(failure.replace("FATAL: ", "").splitLines()[0])
    r.checked.inc
    return
  if not log.enabled:
    return
  if logDrift(log, log.before).contradicts == 0:
    try:
      # A pending payload this check published is this command's own
      # change. With a file that already disagreed with the log the check
      # publishes nothing, and so signs nothing.
      finishLog(repo, cfg, log)
    except CatchableError as problem:
      r.problems.add(problem.msg.replace("FATAL: ", "").splitLines()[0])
      r.checked.inc
  let disk = diskState(repo)
  let d = logDrift(log, disk)
  if keyless:
    r.checked.inc(log.state.len)
  for p in d.changed:
    r.problems.add(&"vault log: changed {p}")
  for p in d.missing:
    r.problems.add(&"vault log: missing {p}")
  for p in d.revived:
    r.problems.add(&"vault log: {p} was removed and is back")
  for p in d.stray:
    r.problems.add(&"vault log: {p} is not in the log")
  if not keyless:
    for p in d.unlogged:
      r.problems.add(&"vault log: {p} is not in the log")

proc checkVault*(repo: string, cfg: GpgConfig, digests = ""): CheckResult =
  ## Verify payloads against the records this identity can open.
  ##
  ## With no decrypt key, and only when `--public-only` was set, compare
  ## payload ids to `.vault/blob-index`. That file is unsigned. A public
  ## writer rewrites it while appending, so a match detects accidental drift
  ## (a blob edited or deleted outside nimvault), not a plant. `--digests`
  ## diffs a snapshot taken outside the change. That is the tamper signal.
  ##
  ## A missing age identity or gpg secret key is not `--public-only`. On a
  ## signer-configured vault `check` fails instead of reporting success.
  ##
  ## `status` answers a different question: it compares the *plaintext* on this
  ## machine against the manifest's `contentHash`, so it says nothing about
  ## whether each blob still matches the hash the manifest records for it.
  ##
  ## The records are a signed list of per-blob digests, which is a one-level
  ## Merkle construction (Merkle, CRYPTO 1987, doi:10.1007/3-540-48184-2_32).
  ## Reading those digests takes the secret key that opens the records.
  ## A payload whose record this identity cannot open is not "added": the
  ## record is still there. Holds the vault lock for the pending-blob rename
  ## in `resolveBlob` on the keyed path.
  result.keyless = publicKeyOnly(cfg)
  result.anchor = if result.keyless: "blob-index" else: "manifest"
  if result.keyless and not explicitPublicOnly(cfg) and recordsNeedSig(cfg):
    result.anchor = "none"
    result.checked.inc
    result.problems.add(
      "no decrypt key for a signer-configured vault; pass --public-only to " &
      "compare ciphertext drift, and --digests to check for tampering")
    diffDigests(repo, digests, result)
    finishLists(result)
    return

  if result.keyless:
    var keylessLog: VaultLog
    var keylessFailure = ""
    block:
      let lk {.used.} = acquire(repo)
      try:
        keylessLog = beginLog(repo, cfg, guard = false)
      except CatchableError as problem:
        keylessFailure = problem.msg
      if keylessLog.enabled or logEnabled(repo):
        # The log is signed and its signature needs public keys only, so
        # this comparison detects a plant. The blob-index cannot.
        result.anchor = "log"
        noteLogProblems(repo, cfg, keylessLog, keylessFailure, result,
                        keyless = true)
        diffDigests(repo, digests, result)
        finishLists(result)
        return
    let blobs = payloadBlobHashes(repo)
    let nRec = splitRecordIds(repo).len + appendRecordIds(repo).len
    let residue = vaultSealedResidue(repo, cfg)
    template noteGone() =
      if digests.len > 0:
        result.anchor = "digests"
      else:
        result.anchor = "none"
        result.checked.inc
        result.problems.add(
          "blob-index and records are gone; this is not an empty vault. " &
          "Pass --digests to check ciphertext")
    if blobIndexExists(repo):
      let index = readBlobIndex(repo)
      var seen = initHashSet[string]()
      for id, hash in blobs:
        result.checked.inc
        seen.incl(id)
        if id notin index:
          result.added.add(id)
          result.problems.add(&"added blob {id} is not in the blob-index")
        elif index[id] != hash:
          result.changed.add(id)
          result.problems.add(&"changed blob {id} does not match the blob-index")
      for id in index.keys:
        if id notin seen:
          result.missing.add(id)
          result.problems.add(&"missing blob {id}")
          result.checked.inc
      if index.len == 0 and blobs.len == 0 and nRec == 0 and residue:
        noteGone()
    elif digests.len == 0 and (blobs.len > 0 or nRec > 0):
      result.anchor = "none"
      result.checked.inc
      result.problems.add("no blob-index and no digest list; cannot check without a key")
    elif blobs.len == 0 and nRec == 0 and residue:
      noteGone()
    elif digests.len > 0:
      result.anchor = "digests"
    noteLogProblems(repo, cfg, keylessLog, keylessFailure, result,
                    keyless = true)
    diffDigests(repo, digests, result)
    finishLists(result)
    return

  let lk {.used.} = acquire(repo)
  var vlog: VaultLog
  var vlogFailure = ""
  try:
    vlog = beginLog(repo, cfg, guard = false)
  except CatchableError as problem:
    vlogFailure = problem.msg
  # A pending payload is published only when the log has nothing against
  # the files: a record that was put back names an old payload, and a
  # pending file with those bytes would otherwise replace the live one.
  let logClean = vlogFailure.len == 0 and
    (not vlog.enabled or logDrift(vlog, vlog.before).contradicts == 0)
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  let entries = meta.entries
  result.unopened = meta.unopened
  if meta.unparsed > 0:
    result.problems.add(&"{meta.unparsed} record(s) open but hold no entry " &
                        "this version can read")
    result.checked.inc
  elif entries.len == 0 and (splitRecordIds(repo).len > 0 or
                             (appendRecordIds(repo).len > 0 and
                              meta.skippedAppends.len == 0)):
    result.problems.add(UnreadableRecords)
    result.checked.inc
  for s in meta.skippedAppends:
    result.problems.add(s.msg)
    result.checked.inc
  var known = initHashSet[string]()
  for e in entries:
    known.incl(e.id)
    result.checked.inc
    let blob = resolveBlob(repo, cfg, e.id, e.hash, promote = logClean)
    if blob.len == 0:
      let live = findBlob(repo, cfg, e.id)
      let pend = crypto.blobPath(repo, cfg, e.id) & ".pending"
      if fileExists(live) or fileExists(pend):
        result.changed.add(e.id)
        result.problems.add(&"blob does not match the manifest for {e.path}")
      else:
        result.missing.add(e.id)
        result.problems.add(&"no blob for {e.path}")
      continue
    if not fileExists(blob):
      result.missing.add(e.id)
      result.problems.add(&"no blob for {e.path}")
      continue
    if e.hash.len == 0:
      result.problems.add(&"no recorded hash for {e.path} (v1 manifest)")
      continue
    let actual = sha256sum(blob)
    if actual != e.hash:
      result.changed.add(e.id)
      result.problems.add(&"blob does not match the manifest for {e.path}")
  # A payload with no record at all is a plant. A record this identity cannot
  # open still names its blob, and check must not fail the wrap group for it.
  # An unsigned append id is not "added": skippedAppends already names it,
  # and the signed entry wins when the path or id collides. The blob-index
  # is not consulted here; it is unsigned.
  var recorded = splitRecordIds(repo)
  for id in appendRecordIds(repo):
    recorded.incl(id)
  for id in payloadBlobHashes(repo).keys:
    if id notin known and id notin recorded:
      result.added.add(id)
      result.problems.add(&"added blob {id} is not in the manifest")
  if entries.len > 0 and meta.envelope and keyFiles(repo, cfg).len == 0 and
     not hasSplitEntries(repo) and not hasAppendEntries(repo):
    result.problems.add("no data-key file; this vault cannot be unsealed")
    result.checked.inc
  noteLogProblems(repo, cfg, vlog, vlogFailure, result, keyless = false)
  diffDigests(repo, digests, result)
  finishLists(result)

proc checkJson*(r: CheckResult): string =
  let node = %*{
    "ok": r.problems.len == 0,
    "keyless": r.keyless,
    "anchor": r.anchor,
    "checked": r.checked,
    "problems": r.problems,
    "manifest": {"added": r.added, "changed": r.changed, "missing": r.missing},
    "digests": {"added": r.digestAdded, "changed": r.digestChanged,
                "missing": r.digestMissing},
  }
  $(node) & "\n"

proc checkReport*(repo: string, cfg: GpgConfig): string =
  ## Library-friendly check (no colors, no exit).
  let r = checkVault(repo, cfg)
  if r.checked == 0 and r.problems.len == 0:
    return "vault is empty\n"
  for p in r.problems:
    result.add &"  {p}\n"
  if r.unopened > 0:
    result.add &"  could not open {r.unopened} record(s) with this machine's secret keys.\n"
  if r.problems.len == 0:
    if r.keyless and r.anchor == "log":
      result.add &"{r.checked} file(s) match the signed vault log.\n"
    elif r.keyless:
      result.add &"{r.checked} blobs match the blob-index (accidental drift only; --digests is the tamper check).\n"
    else:
      result.add &"{r.checked} entries consistent with the manifest.\n"
  else:
    result.add &"{r.problems.len} of {r.checked} entries are inconsistent.\n"

proc check*(repo: string, cfg: GpgConfig, digests = "", writeDigests = "",
            asJson = false): int {.discardable.} =
  ## Terminal check. Exit 2 when anything is inconsistent so a hook or a
  ## continuous-integration job fails rather than reporting and passing.
  ## `--write-digests` snapshots ciphertext hashes even when the diff is not
  ## empty: the file is what is on disk. Text mode still raises, which is
  ## what the library callers and the test suite catch.
  let r = checkVault(repo, cfg, digests)
  if writeDigests.len > 0:
    writeDigestFile(writeDigests, vaultCipherDigests(repo))
  if asJson:
    stdout.write checkJson(r)
    if r.problems.len > 0:
      stderr.writeLine(&"check: {r.problems.len} problem(s)")
      return 2
    return 0
  if r.checked == 0 and r.problems.len == 0:
    nvEcho("vault is empty")
    return 0
  banner("Checking vault ...")
  for p in r.problems:
    stderr.writeLine &"  {p}"
  if r.unopened > 0:
    stderr.writeLine(&"  could not open {r.unopened} record(s) with this machine's secret keys")
  if UnreadableRecords in r.problems:
    nvRaise("FATAL: no record opens with the keys on this machine.\n" &
            "  check reads the blob digests from the encrypted records; import " &
            "the secret key of the recipient or of a wrap group.")
  if r.problems.len > 0:
    if r.keyless:
      nvRaise(&"{r.problems.len} of {r.checked} entries are inconsistent " &
              "(seal, or restore the missing blob)", 2)
    nvRaise(&"{r.problems.len} of {r.checked} entries are inconsistent " &
            "(seal, or restore the missing blob)", 2)
  if r.keyless and r.anchor == "log":
    nvEcho(&"\n{r.checked} file(s) match the signed vault log.")
  elif r.keyless:
    nvEcho(&"\n{r.checked} blobs match the blob-index (accidental drift only; --digests is the tamper check).")
  else:
    nvEcho(&"\n{r.checked} entries consistent with the manifest.")
  return 0

proc status*(repo: string, cfg: GpgConfig) =
  ## Terminal status (colors). Delegates logic to statusReport for library reuse.
  ## Holds the vault lock for the pending-blob rename in `resolveBlob`.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  if entries.len == 0:
    echo "vault is empty"
    return

  banner("Vault status")
  var needDecrypt: seq[VaultEntry] = @[]
  for e in entries:
    let localPath = resolvePath(cfg, e.path)
    let blobPath = resolveBlob(repo, cfg, e.id, e.hash)

    if not fileExists(localPath):
      styledEcho fgYellow, &"  [missing]   {e.path}"
      continue

    if not fileExists(blobPath):
      styledEcho fgRed, &"  [no-blob]   {e.path}"
      continue

    let localHash = sha256sum(localPath)
    if e.contentHash.len > 0:
      if localHash == e.contentHash:
        styledEcho fgGreen, &"  [in-sync]   {e.path}"
      else:
        styledEcho fgRed, &"  [modified]  {e.path}"
      continue

    needDecrypt.add(e)

  if needDecrypt.len == 0:
    return

  let batchSize = gpgParallelism()
  let work = privateWorkDir()
  type StRow = tuple[entry: VaultEntry, localHash, tmpPath, status: string, code: int]
  var rows: seq[StRow] = @[]
  try:
    withPrivateUmask:
      for batchStart in countup(0, needDecrypt.high, batchSize):
        let batchEnd = min(batchStart + batchSize - 1, needDecrypt.high)
        var procs: seq[(VaultEntry, string, string, Process)] = @[]
        for i in batchStart .. batchEnd:
          let e = needDecrypt[i]
          let localPath = resolvePath(cfg, e.path)
          let localHash = sha256sum(localPath)
          let blobPath = resolveBlob(repo, cfg, e.id, e.hash)
          let tmpPath = work / e.id
          let p = decryptProcess(cfg, blobPath, tmpPath)
          procs.add((e, localHash, tmpPath, p))
        for (e, localHash, tmpPath, p) in procs:
          discard p.outputStream.readAll()
          let status = p.errorStream.readAll()
          let code = p.waitForExit()
          p.close()
          rows.add((e, localHash, tmpPath, status, code))

    for r in rows:
      if r.code != 0:
        styledEcho fgRed, &"  [error]     {r.entry.path}"
        continue
      let vaultHash = sha256sum(r.tmpPath)
      if r.localHash == vaultHash:
        styledEcho fgGreen, &"  [in-sync]   {r.entry.path}"
      else:
        styledEcho fgRed, &"  [modified]  {r.entry.path}"
  finally:
    discardPrivate(work)

proc statusJson*(repo: string, cfg: GpgConfig): string =
  ## Same states as `statusReport`, as a list of path and state.
  var entries = newJArray()
  for line in statusReport(repo, cfg).splitLines():
    let s = line.strip()
    if s.len == 0 or s == "Vault status" or s == "vault is empty":
      continue
    if s.startsWith('[') and ']' in s:
      let close = s.find(']')
      entries.add(%*{
        "state": s[1 ..< close],
        "path": s[close + 1 .. ^1].strip(),
      })
  $(%*{"ok": true, "entries": entries}) & "\n"

proc whoRows*(repo: string, cfg: GpgConfig,
             only: seq[string] = @[]): seq[(string, seq[string], string)] =
  ## Path, recipients, and the wrap rule that selected them.
  ##
  ## With no paths, this reads the manifest. With paths, it uses the rules
  ## alone, so a machine that cannot open the vault can still see who a new
  ## file would be sealed to.
  if only.len > 0:
    for raw in only:
      let stored = storePath(cfg, toAbs(cfg, raw), repo)
      let (recips, rule) = wrapMatch(cfg, stored)
      result.add((stored, recips, rule))
    return
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let entries = loadManifest(repo, cfg = cfg)
  for e in entries:
    let (recips, rule) = wrapMatch(cfg, e.path)
    result.add((e.path, recips, rule))

proc whoReport*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): string =
  ## Recipients that the current wrap rules assign to each entry.
  let rows = whoRows(repo, cfg, only)
  if rows.len == 0:
    return "vault is empty\n"
  for (path, recips, rule) in rows:
    result.add &"{path}\t{recips.join(\",\")}\t{rule}\n"

proc whoJson*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): string =
  var entries = newJArray()
  for (path, recips, rule) in whoRows(repo, cfg, only):
    var rec = newJArray()
    for r in recips:
      rec.add(%r)
    entries.add(%*{
      "path": path,
      "recipients": rec,
      "rule": rule,
    })
  $(%*{"ok": true, "entries": entries}) & "\n"

proc who*(repo: string, cfg: GpgConfig, only: seq[string] = @[], asJson = false) =
  if asJson:
    stdout.write whoJson(repo, cfg, only)
  else:
    stdout.write whoReport(repo, cfg, only)

proc editorLeftovers(path: string): seq[string] =
  ## Editor copies that sit beside a vaulted file and are not themselves entries.
  let name = path.extractFilename
  let dir = path.parentDir
  result.add(path & "~")
  result.add(dir / ("#" & name & "#"))
  result.add(dir / (".#" & name))
  for ext in [".swp", ".swo", ".swn", ".swx"]:
    result.add(dir / ("." & name & ext))

proc lockPlaintext*(repo: string, cfg: GpgConfig, allowUnsigned = false) =
  ## Remove in-sync plaintext. The vault entry stays; unseal brings it back.
  ## A modified file is refused: lock is not a way to discard unsealed edits.
  ## The blob has to match the record first. Otherwise the plaintext is the
  ## only remaining copy, and deleting it is not a lock.
  ##
  ## Records are verified as `unseal` verifies them. `--allow-unsigned`
  ## accepts missing signatures; a present one must still verify.
  ## Editor backups go only with an entry that is present and matches its
  ## recorded hash; for any other entry the record is the sole evidence that
  ## the backup is a copy of a vaulted file.
  let lk {.used.} = acquire(repo)
  var vlog = readerLog(repo, cfg, allowUnsigned)
  defer: closeLog(repo, cfg, vlog)
  let entries = loadManifest(repo, verifySig = not allowUnsigned, cfg = cfg,
                             checkPresent = true)
  if entries.len == 0:
    nvEcho("vault is empty")
    return
  for e in entries:
    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      nvRaise("  Possible directory traversal attack.")
    assertWritePath(cfg, repo, resolvePath(cfg, e.path))
  var doomed: seq[string] = @[]
  for e in entries:
    let local = resolvePath(cfg, e.path)
    if not fileExists(local):
      continue
    if e.contentHash.len == 0 or sha256sum(local) != e.contentHash:
      nvRaise(&"FATAL: {e.path} is modified; seal or restore it before lock")
    let blob = resolveBlob(repo, cfg, e.id, e.hash)
    if e.hash.len == 0 or not fileExists(blob) or sha256sum(blob) != e.hash:
      nvRaise(&"FATAL: {e.path} has no intact blob; refusing to delete plaintext")
    doomed.add(local)
  var removed = 0
  for local in doomed:
    shredFile(local)
    for extra in editorLeftovers(local):
      shredFile(extra)
    inc removed
    nvEcho(&"  {local}")
  nvEcho(&"\nLocked {removed} file(s); unseal to restore.")

proc initVault*(repo, recipient: string) =
  ## Write `.vault/config` so later commands have a recipient.
  ensureVaultDir(repo)
  let cfgPath = repo / ".vault" / "config"
  if fileExists(cfgPath):
    nvRaise(&"FATAL: vault already initialised: {cfgPath}")
  var rec = recipient.strip()
  if rec.len == 0:
    rec = getEnv("NIMVAULT_GPG_RECIPIENT").strip()
  if rec.len == 0:
    nvRaise("FATAL: init needs --recipient or NIMVAULT_GPG_RECIPIENT")
  if '\n' in rec or '\r' in rec:
    nvRaise("FATAL: recipient must be a single line")
  writeFile(cfgPath, &"recipient = {rec}\n")
  setFilePermissions(cfgPath, {fpUserRead, fpUserWrite})
  if not logEnabled(repo) and diskState(repo).len == 0:
    # An empty vault at a path that held another one does not inherit the
    # log checkpoints this checkout remembered for the old vault. With any
    # ciphertext present they stay: files and no log is what a stripped
    # log looks like.
    forgetPins(repo)
  nvEcho(&"initialised {cfgPath}")

proc redirectedHooksDir*(repo: string): string =
  ## The directory git runs hooks from when `core.hooksPath` sends it away from
  ## `.git/hooks`, or "" when `.git/hooks` is the one that runs. With a global
  ## hooksPath, git never looks in `.git/hooks`: hooks written there are inert,
  ## and `nimvault check` on push silently stops guarding the vault.
  let (outp, code) = execCmdEx(
    "git -C " & repo.quoteShell & " config --get core.hooksPath")
  let raw = outp.strip()
  if code != 0 or raw.len == 0:
    return ""
  var dir = expandHome(raw)
  if not dir.isAbsolute:
    dir = repo / dir
  let own = repo / ".git" / "hooks"
  if dir.normalizedPath == own.normalizedPath:
    return ""
  if dirExists(dir) and dirExists(own) and sameFile(dir, own):
    return ""
  dir

proc installedHooksInactive*(repo: string): string =
  ## Non-empty when nimvault's hooks sit in `.git/hooks` but git runs another
  ## directory: names that directory, so `doctor` can say why nothing ran.
  let own = repo / ".git" / "hooks" / "pre-push"
  if not fileExists(own) or "nimvault" notin readFile(own):
    return ""
  redirectedHooksDir(repo)

proc installHooks*(repo: string) =
  ## Install a pre-commit hook that scans the index and a pre-push hook that
  ## scans the commits being pushed, then runs `nimvault check`. Refuse to
  ## overwrite an existing hook. A worktree scan misses a staged secret and
  ## a secret that was committed and then deleted from the worktree.
  ##
  ## Refuse as well when `core.hooksPath` points git elsewhere: reporting
  ## "installed" for hooks git will never run is the reassuring kind of
  ## failure. A blob replaced outside nimvault, with its record left behind,
  ## then reaches the remote unchecked and fails on another machine's unseal.
  let hooks = repo / ".git" / "hooks"
  if not dirExists(hooks):
    nvRaise("FATAL: not a git repository (no .git/hooks)")
  let elsewhere = redirectedHooksDir(repo)
  if elsewhere.len > 0:
    nvRaise(&"FATAL: core.hooksPath is {elsewhere}; git runs hooks from " &
            "there and never from .git/hooks, so hooks installed here would " &
            "not run.\n" &
            &"  Run `nimvault scan --cached` from {elsewhere}/pre-commit and " &
            &"`nimvault check` from {elsewhere}/pre-push for this repository,\n" &
            "  or have those hooks run .git/hooks/<name> when it exists, " &
            "or set `git config core.hooksPath .git/hooks` in this repository " &
            "and run `nimvault hook` again.")
  let prePush = hooks / "pre-push"
  let preCommit = hooks / "pre-commit"
  if fileExists(prePush):
    nvRaise(&"FATAL: {prePush} already exists")
  if fileExists(preCommit):
    nvRaise(&"FATAL: {preCommit} already exists")
  writeFile(preCommit, """#!/bin/sh
set -eu
cd "$(git rev-parse --show-toplevel)"
exec nimvault scan --cached
""")
  # A push to a named remote skips commits its tracking refs already reach,
  # so a new branch is not judged on history that is already public. A push
  # to a bare URL has no tracking refs and scans everything the range holds.
  writeFile(prePush, """#!/bin/sh
set -eu
cd "$(git rev-parse --show-toplevel)"
remote="${1:-}"
known=""
if [ -n "$remote" ] && git config --get "remote.$remote.url" >/dev/null 2>&1; then
  known="--remote=$remote"
fi
status=0
while read -r local_ref local_sha remote_ref remote_sha; do
  case "$local_sha" in
    0000000000000000000000000000000000000000*) continue ;;
  esac
  case "$remote_sha" in
    0000000000000000000000000000000000000000*)
      nimvault scan --rev "$local_sha" $known || status=1
      ;;
    *)
      nimvault scan --rev "${remote_sha}..${local_sha}" $known || status=1
      ;;
  esac
done
nimvault check || status=1
exit "$status"
""")
  let exe = {fpUserRead, fpUserWrite, fpUserExec}
  setFilePermissions(prePush, exe)
  setFilePermissions(preCommit, exe)
  nvEcho(&"installed {prePush}")
  nvEcho(&"installed {preCommit}")

type DoctorInfo* = tuple[text: string, problems: seq[string]]

proc doctorInfo*(repo: string, cfg: GpgConfig): DoctorInfo =
  ## What a human or CI needs to know before seal/unseal: binaries, recipient,
  ## backend, pointer, lock directory, and `check`.
  var problems: seq[string] = @[]
  var text = ""
  let rec = if cfg.recipient.len > 0: cfg.recipient else: "(none)"
  text.add &"vault:     {repo}\n"
  text.add &"backend:   {cfg.backend}\n"
  text.add &"recipient: {rec}\n"
  if findExe("gpg").len == 0:
    problems.add("gpg is not on PATH")
  else:
    text.add "gpg:       ok\n"
  if cfg.usesAge:
    if findExe("age").len == 0 and findExe("rage").len == 0:
      problems.add("age is not on PATH")
    else:
      text.add "age:       ok\n"
    if cfg.identity.len == 0:
      problems.add("age identity is not configured")
  let nAppend = appendRecordIds(repo).len
  if nAppend > 0:
    text.add &"fragments: {nAppend} unsigned\n"
  let enc = findManifest(repo, cfg)
  if enc.len > 0 or hasSplitEntries(repo) or nAppend > 0:
    if enc.len > 0:
      text.add &"manifest:  {enc.extractFilename}\n"
    else:
      text.add "manifest:  (none)\n"
    let chk = checkVault(repo, cfg)
    if chk.problems.len == 0:
      text.add &"check:     {chk.checked} entries consistent\n"
    else:
      for p in chk.problems:
        problems.add(p)
  else:
    text.add "manifest:  (none)\n"
  let inactive = installedHooksInactive(repo)
  if inactive.len > 0:
    problems.add(&"hooks in .git/hooks never run: core.hooksPath is {inactive}")
  (text, problems)

proc doctorReport*(repo: string, cfg: GpgConfig): string =
  let info = doctorInfo(repo, cfg)
  result = info.text
  if info.problems.len > 0:
    result.add "problems:\n"
    for p in info.problems:
      result.add &"  {p}\n"
    nvRaise(result.strip(), 2)

proc doctorJson*(repo: string, cfg: GpgConfig): string =
  let info = doctorInfo(repo, cfg)
  let lines = info.text.splitLines()
  var fields = newJObject()
  for line in lines:
    let sp = line.find(':')
    if sp > 0:
      fields[line[0 ..< sp].strip()] = %line[sp + 1 .. ^1].strip()
  let node = %*{
    "ok": info.problems.len == 0,
    "fields": fields,
    "problems": info.problems,
  }
  $(node) & "\n"

proc doctor*(repo: string, cfg: GpgConfig, asJson = false) =
  if asJson:
    let info = doctorInfo(repo, cfg)
    stdout.write doctorJson(repo, cfg)
    if info.problems.len > 0:
      nvRaise(&"doctor: {info.problems.len} problem(s)", 2)
  else:
    stdout.write doctorReport(repo, cfg)

# --- Library / C ABI report wrappers (return text, raise NimvaultError, honor nvQuiet) ---

proc logReport*(repo: string, cfg: GpgConfig): string =
  ## The writers of the vault log, their sizes and roots, and every file
  ## under `.vault/` that the log does not match.
  let lk {.used.} = acquire(repo)
  let log = loadVaultLog(repo, cfg)
  if not log.enabled:
    return "this vault has no log; `nimvault log init` starts one\n"
  let mine = localWriter(repo, create = false)
  var leaves = 0
  for w in log.writers:
    leaves += w.leaves.len
  result.add(&"vault log: {log.writers.len} writer(s), {leaves} leaves, " &
             &"{log.state.len} file(s)\n")
  for w in log.writers:
    result.add(&"  {w.writer}  {w.leaves.len} leaves  root " &
               toHexLower(w.root)[0 ..< 16])
    if w.writer == mine:
      result.add("  (this checkout)")
    if w.trailing > 0:
      result.add(&"  ({w.trailing} unsigned at the end)")
    result.add("\n")
  let d = logDrift(log, diskState(repo))
  for p in d.changed:
    result.add(&"  changed {p}\n")
  for p in d.missing:
    result.add(&"  missing {p}\n")
  for p in d.revived:
    result.add(&"  removed and back {p}\n")
  for p in d.stray:
    result.add(&"  not in the log {p}\n")
  for p in d.unlogged:
    result.add(&"  unsigned, not in the log {p}\n")
  if d.contradicts + d.unlogged.len == 0:
    result.add("every file under .vault matches the log\n")

proc logInit*(repo: string, cfg: GpgConfig, reset = false): int =
  ## Start the vault log from the files on disk. Returns the leaves written.
  let lk {.used.} = acquire(repo)
  initLog(repo, cfg, reset)

proc logAcceptChanges*(repo: string, cfg: GpgConfig,
                       only: seq[string] = @[]): seq[LogChange] =
  ## Sign the files as they are, all that differ from the log or the ones
  ## named. Returns what was signed; an empty hash is a removal.
  let lk {.used.} = acquire(repo)
  acceptChanges(repo, cfg, only)

proc logAccept*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): int =
  ## `logAcceptChanges`, for a caller that wants the number of leaves.
  logAcceptChanges(repo, cfg, only).len

proc logExport*(repo: string, cfg: GpgConfig, dest: string,
                writer = ""): seq[string] =
  ## Write every log, or the one named, as a tlog-tiles tree under `dest`.
  let lk {.used.} = acquire(repo)
  exportTiles(repo, cfg, dest, writer)

proc logRepin*(repo: string, cfg: GpgConfig) =
  ## Forget what this checkout remembers of the logs and take what verifies
  ## as the starting point.
  let lk {.used.} = acquire(repo)
  forgetPins(repo)
  discard loadVaultLog(repo, cfg)

proc logCommand*(repo: string, cfg: GpgConfig, action: string,
                 paths: seq[string] = @[], dest = "", writer = "",
                 reset = false) =
  ## `nimvault log` on a terminal.
  case action
  of "", "status":
    stdout.write logReport(repo, cfg)
  of "init":
    let n = logInit(repo, cfg, reset)
    nvEcho(&"Vault log started: {n} file(s) signed.")
  of "accept":
    let signed = logAcceptChanges(repo, cfg, paths)
    for c in signed:
      if c.hash.len > 0:
        nvEcho(&"  signed {c.path}")
      else:
        nvEcho(&"  signed the removal of {c.path}")
    nvEcho(&"{signed.len} leaf(s) appended to the vault log.")
  of "export":
    if dest.len == 0:
      nvRaise("usage: nimvault log export --dir DIR [--writer ID]")
    for d in logExport(repo, cfg, dest, writer):
      nvEcho(d)
  of "repin":
    logRepin(repo, cfg)
    nvEcho("This checkout trusts the vault log as it stands.")
  else:
    nvRaise(&"FATAL: unknown log action `{action}`; use status, init, " &
            "accept, export or repin")

proc sealReport*(repo: string, cfg: GpgConfig): string =
  seal(repo, cfg)
  "Sealed vault entries.\n"

proc unsealReport*(repo: string, cfg: GpgConfig, allowUnsigned = false,
                   only: seq[string] = @[]): string =
  unseal(repo, cfg, allowUnsigned, only)
  "Unsealed vault entries.\n"

proc addReport*(repo, path: string, cfg: GpgConfig, noGitignore = false): string =
  add(repo, path, cfg, noGitignore)
  "Added " & path & "\n"

proc addDirReport*(repo, dirPath: string, cfg: GpgConfig, noGitignore = false): string =
  addDir(repo, dirPath, cfg, noGitignore)
  "Added directory " & dirPath & "\n"

proc removeReport*(repo, path: string, cfg: GpgConfig): string =
  remove(repo, path, cfg)
  "Removed " & path & "\n"

proc moveReport*(repo, oldPath, newPath: string, cfg: GpgConfig): string =
  move(repo, oldPath, newPath, cfg)
  "Moved " & oldPath & " -> " & newPath & "\n"

proc scanReport*(repo, target: string, cfg: GpgConfig): string =
  ## Scan without process exit. Returns report; raises only on I/O errors.
  ## If secrets found, still returns the report text (no raise) so MCP can show it.
  # Re-implement minimal: call scan logic is exit-based — run and catch
  try:
    scan(repo, target, cfg)
    result = "scanned; no unvaulted secrets found\n"
  except NimvaultError as e:
    # scan uses nvRaise for "found secrets" path if we converted quit — treat message as report
    result = e.msg & "\n"
