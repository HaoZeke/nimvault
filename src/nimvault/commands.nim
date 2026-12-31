## Vault commands: seal, unseal, add, rm, mv, list, status, scan.
##
## All commands take a repo path and GpgConfig.
## Parallel GPG via startProcess with direct invocation (no shell).

import std/[os, osproc, strutils, strformat, streams, terminal, sets, sequtils,
            tables, posix, json, algorithm, options]
import ./gpg, ./manifest, ./crypto, ./lock, ./dek, ./fsat, ./vaultlog
from ./tlog import toHexLower, shown
from ./vaultrepo import gitCapture
# NimvaultError, nvRaise, nvQuiet from gpg

proc recordsNeedSig(cfg: GpgConfig): bool =
  ## `signer = none` vaults have no record signature to check.
  cfg.effectiveSigner != "none"

proc guardRead(repo: string, cfg: GpgConfig, allowUnsigned = false) =
  ## Compare what a reading command is about to trust with the vault log. The
  ## command itself writes nothing the log speaks for, so it signs nothing.
  ##
  ## `--allow-unsigned` waives signatures, and a checkpoint signature is one of
  ## them. A `signer = none` vault has none to waive: its log still says what
  ## every file hashes to and what this checkout has seen, so it is checked
  ## either way.
  if not (allowUnsigned and recordsNeedSig(cfg)):
    discard beginLog(repo, cfg)

proc readBlob(repo: string, cfg: GpgConfig, id, hash: string): string =
  ## `resolveBlob` for a command that reads. A payload that still has its
  ## `.pending` name is renamed into place only in a vault without a log: the
  ## rename is a change the log would have to sign.
  resolveBlob(repo, cfg, id, hash, promote = not logEnabled(repo))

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
  when defined(windows):
    let rel = relativePath(path, base, '/')
    rel.len > 0 and not rel.isAbsolute and rel != ".." and not rel.startsWith("../")
  else:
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
  var flags: cint
  when defined(windows):
    flags = ODirectory or ONoFollow
    result = openVolumeRoot(norm)
  else:
    flags = posix.O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC
    result = posix.open("/".cstring, flags)
  if result < 0:
    when defined(windows):
      nvRaise("FATAL: cannot open the volume root for secure path walk")
    else:
      nvRaise("FATAL: cannot open / for secure path walk")
  if norm == "/":
    return
  when defined(windows):
    var skipVol = leadingVolumeParts(norm)
  for part in norm.split(DirSep):
    if part.len == 0 or part == ".":
      continue
    if part == "..":
      discard posix.close(result)
      nvRaise(&"FATAL: refusing parent component in path: {path}")
    when defined(windows):
      if skipVol > 0:
        dec skipVol
        continue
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
  var createFlags: cint
  when defined(windows):
    createFlags = posix.O_WRONLY or posix.O_CREAT or posix.O_EXCL or ONoFollow
  else:
    createFlags = posix.O_WRONLY or posix.O_CREAT or posix.O_EXCL or
                  O_CLOEXEC or ONoFollow
  let fd = openAt(dirFd, tmpName.cstring, createFlags, 0o600.Mode)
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
  var flags: cint
  when defined(windows):
    flags = ODirectory or ONoFollow
  else:
    flags = posix.O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC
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
  when defined(windows):
    template sameAsHeld(fdNow: cint): bool =
      sameOpenFile(sp.dirFd, fdNow)
  else:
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
  when defined(windows):
    heldName(sp.dirFd, sp.fd, sp.tmpName.cstring)
  else:
    var mine, named: Stat
    fstat(sp.fd, mine) == 0 and
      fstatAt(sp.dirFd, sp.tmpName.cstring, named, AtSymlinkNoFollow) == 0 and
      sameFile(mine, named)

proc destStillNamed(sp: StagedPath): bool =
  ## Whether the destination name still refers to this staged file.
  when defined(windows):
    heldName(sp.dirFd, sp.fd, sp.destName.cstring)
  else:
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
  when defined(windows):
    # Unix mode bits are not how Windows grants access. Owner-only is the
    # 0600 this file was created with; a shebang is not an executable bit.
    if not ownerOnlyFd(sp.fd):
      nvRaise(&"FATAL: cannot set the mode of the plaintext for {dest}")
  else:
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
  let placed =
    when defined(windows):
      renameHeld(sp.fd, sp.dirFd, sp.destName)
    else:
      renameAt(sp.dirFd, sp.tmpName.cstring, sp.dirFd, sp.destName.cstring)
  if placed != 0:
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
  ## The absolute path a user-supplied one names. Every command takes it from
  ## here, so all of them accept the same spellings of the same file.
  absolutePath(
    if path.isAbsolute: path
    elif path.startsWith("~/"): expandHome(path)
    elif cfg.root.len > 0: cfg.root / path
    else: path)

proc spelled(cfg: GpgConfig, path: string): string =
  ## The one spelling of the file a manifest path names.
  normalizedPath(absolutePath(resolvePath(cfg, path)))

type Twins = tuple[path, first, second: string]

proc findTwins(cfg: GpgConfig, entries: seq[VaultEntry]): seq[Twins] =
  ## Entries that name one file. Two machines that both add it write two
  ## records, and a merge keeps both.
  var seen = initTable[string, string]()
  for e in entries:
    let path = spelled(cfg, e.path)
    if path in seen:
      result.add((e.path, seen[path], e.id))
    else:
      seen[path] = e.id

proc refuseTwins(cfg: GpgConfig, entries: seq[VaultEntry]) =
  ## Which of two entries is the file only somebody who looks can tell.
  for t in findTwins(cfg, entries):
    nvRaise(&"FATAL: ambiguous vault path: {t.path}\n" &
            &"  The entries {t.first} and {t.second} both name it; it was " &
            "added twice.\n  With the right file on disk, `nimvault rm` takes " &
            "both out and `nimvault add` puts it back.")

proc gitMust(repo: string, args: seq[string]): string =
  let got = gitCapture(repo, args)
  if got.code != 0:
    nvRaise("FATAL: git " & args.join(" ") & " failed")
  got.outp

proc splitZ(s: string): seq[string] =
  for part in s.split('\0'):
    if part.len > 0:
      result.add(part)

proc canonicalPath(path: string): string =
  ## `path` with the symlinks in its directories resolved, so a vaulted file
  ## and the same file named through another spelling of a directory match.
  let abs = normalizedPath(absolutePath(path))
  try:
    resolvedParentForWrite(abs) / abs.extractFilename
  except CatchableError:
    abs

proc pathInRepo(repo, path: string): string =
  ## `path` relative to the vault's repository, or "" when it lies elsewhere.
  ## Links in its directories are resolved: git knows the file by its real
  ## place.
  let base = resolvedBase(repo)
  let real = canonicalPath(path)
  if real != base and insideBase(base, real): relativePath(real, base)
  else: ""

proc workTreeOf(path: string): string =
  ## The git work tree that holds `path`, or "": the nearest directory above it
  ## that has a `.git`.
  var dir = path.parentDir
  while dir.len > 0:
    if dirExists(dir / ".git") or fileExists(dir / ".git"):
      return dir
    dir = dir.parentDir

proc ownTrees(repo: string, cfg: GpgConfig): seq[string] =
  ## The work trees a vault is about: the one `.vault/` is in, and the one its
  ## root is in. Any other repository is not the vault's to change.
  result.add(workTreeOf(canonicalPath(repo / ".vault")))
  if cfg.root.len > 0:
    result.add(workTreeOf(canonicalPath(cfg.root / "x")))

type Listed = tuple[tree, path: string]

proc gitListed(cfg: GpgConfig, entries: seq[VaultEntry],
               args: seq[string]): seq[Listed] =
  ## The files of `entries` that `git ls-files` names when it is given `args`,
  ## each asked for in the work tree that holds it: the root of a vault can be
  ## another repository than the one the vault is in.
  var inTree = initTable[string, seq[string]]()
  for e in entries:
    let real = canonicalPath(resolvePath(cfg, e.path))
    let tree = workTreeOf(real)
    if tree.len > 0:
      inTree.mgetOrPut(tree, @[]).add(relativePath(real, tree))
  for tree, paths in inTree:
    for first in countup(0, paths.high, 256):
      let batch = paths[first .. min(first + 255, paths.high)]
      let got = gitCapture(tree, @["--literal-pathspecs", "ls-files", "-z"] &
                                 args & @["--"] & batch, there = true)
      if got.code != 0:
        # No repository after all, one git does not read for this user, or no
        # git.
        break
      let listed = toHashSet(splitZ(got.outp))
      for path in batch:
        if path in listed:
          result.add((tree, path))
  result.sort()

proc refuseTracked(repo: string, cfg: GpgConfig, entries: seq[VaultEntry]) =
  ## Stop when git tracks a file the vault keeps, in the repository of the
  ## vault or in the one its root is in. Whoever can push there can add a file
  ## at such a path, and a pull puts it over the ignored plaintext without a
  ## word: `seal` would then sign what they wrote, and what `unseal` puts there
  ## goes into the next commit. A file in some other repository can be tracked
  ## on purpose, so that one is only named.
  let own = ownTrees(repo, cfg)
  var bad: seq[string] = @[]
  for (tree, path) in gitListed(cfg, entries, @[]):
    if tree in own:
      bad.add(tree / path)
    else:
      stderr.writeLine(&"WARNING: git tracks {shown(tree / path)}, which " &
                       "this vault keeps")
  if bad.len > 0:
    nvRaise(&"FATAL: git tracks {bad.len} file(s) this vault keeps:\n  " &
            bad.mapIt(shown(it)).join("\n  ") &
            "\n  A pull may have put them there, and the next commit would " &
            "publish the plaintext.\n  Look at what they hold, then run " &
            "`git rm --cached -- PATH`.")

proc warnUnignored(cfg: GpgConfig, entries: seq[VaultEntry]) =
  ## Name the plaintext that `git add .` would pick up. `add` writes the
  ## ignore line where it runs, and a merge can lose it.
  for (tree, path) in gitListed(cfg, entries, @["-o", "--exclude-standard"]):
    stderr.writeLine(&"WARNING: {shown(tree / path)} is NOT gitignored")

proc selectEntries(cfg: GpgConfig, entries: seq[VaultEntry],
                   only: seq[string]): seq[VaultEntry] =
  ## Narrow the manifest to the entries the caller named. A selector matches a
  ## single entry by path, or every entry beneath it when it names a directory.
  ##
  ## A selector that matches nothing is an error rather than a quiet no-op. The
  ## caller asked for something specific; unsealing zero files and reporting
  ## success would look identical to having done the work.
  for sel in only:
    let abs = normalizedPath(toAbs(cfg, sel))
    let prefix = abs & "/"
    var matched = 0
    for e in entries:
      let resolved = spelled(cfg, e.path)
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
  refuseTwins(cfg, entries)
  for sel in only:
    if sel.len == 0:
      nvRaise("FATAL: seal requires a non-empty file path")
    let abs = normalizedPath(toAbs(cfg, sel))
    let matches = entries.filterIt(spelled(cfg, it.path) == abs)
    if matches.len == 0:
      nvRaise(&"Not in vault: {sel} (seal accepts exact file paths)")
    let entry = matches[0]
    if not isPathSafe(cfg, entry.path):
      nvRaise(&"FATAL: unsafe path in manifest: {entry.path}")
    if not result.anyIt(it.id == entry.id):
      result.add(entry)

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
  # No record receives these legacy keys. Preserve the only copy for
  # entries still named in a combined manifest.
  let remaining = deksForEntries(repo, cfg, entries, deks)
  var live: DekTable
  var groupOf = initTable[string, string]()
  var recipsOf = initTable[string, seq[string]]()
  for e in entries:
    if remaining.hasKey(e.id):
      live[e.id] = remaining[e.id]
    let recips = recipientsFor(cfg, e.path)
    let gid = groupId(recips)
    groupOf[e.id] = gid
    recipsOf[gid] = recips
  if live.len == 0:
    discard retireKeyFiles(repo, cfg)
    return
  saveDeksGrouped(repo, cfg, live, groupOf, recipsOf)

proc trackGitignore(repo, absPath, storedPath: string, cfg: GpgConfig,
                    noGitignore: bool) =
  ## Keep the plaintext at `absPath` out of git, in the work tree that holds
  ## it: refuse a file git tracks, and write a `.gitignore` line for one git
  ## does not ignore. In a repository that is not the vault's to change both
  ## are only named, and a file in no repository needs no line.
  let real = canonicalPath(absPath)
  let tree = workTreeOf(real)
  let ours = tree.len == 0 or tree in ownTrees(repo, cfg)
  var base = tree
  if ours and pathInRepo(repo, absPath).len > 0:
    # `--vault DIR` can name a directory below the top of its work tree; the
    # line then goes into the file beside `.vault/`.
    base = resolvedBase(repo)
  if base.len == 0:
    return
  let rel = relativePath(real, base)
  let listed = gitCapture(base, @["--literal-pathspecs", "ls-files", "-z",
                                  "--", rel], there = true)
  if listed.code == 0 and listed.outp.len > 0:
    if ours:
      nvRaise(&"FATAL: {shown(storedPath)} is already tracked by git\n" &
              &"  Run 'git rm --cached -- {rel.quoteShell}' in {base} to " &
              "untrack it first.")
    stderr.writeLine(&"WARNING: git tracks {shown(real)}, which this vault keeps")
    return

  proc checkIgnore(): int =
    # 0 ignored, 1 not, 128 no repository to ask. The `./` keeps a name that
    # starts with a colon from reading as pathspec magic.
    gitCapture(base, @["check-ignore", "-q", "--", "./" & rel],
               there = true).code

  let before = checkIgnore()
  if before == 0:
    return
  if noGitignore or not ours:
    if ours or before == 1:
      stderr.writeLine(&"WARNING: {shown(storedPath)} is NOT gitignored")
    return
  let target = base / ".gitignore"
  if symlinkExists(target):
    # git does not read a linked .gitignore, and the line would go to whatever
    # file the link names.
    nvRaise(&"FATAL: {target} is a symbolic link, which git ignores.\n" &
            "  Replace it with a file, or pass --no-gitignore.")
  try:
    let have = if fileExists(target): readFile(target) else: ""
    let f = open(target, fmAppend)
    defer: f.close()
    if have.len > 0 and have[^1] != '\n':
      # The line would become the tail of the last pattern, and break both.
      f.write("\n")
    f.write(gitignorePattern(rel) & "\n")
  except IOError:
    stderr.writeLine(&"WARNING: {shown(storedPath)} is NOT gitignored -- " &
                     "could not write .gitignore")
    return
  # Another .gitignore further down, or a later line, can take the pattern
  # back.
  if checkIgnore() == 1:
    nvRaise(&"FATAL: git still does not ignore {shown(storedPath)} after a " &
            &"line for it went into {target}.\n  Another rule takes it back " &
            "(`git check-ignore -v`). The vault is unchanged.")
  stderr.writeLine(&"Added {shown(rel)} to {shown(target)}")

proc samePath(a, b: string): bool =
  ## One file under two spellings, as in `/x/./y` and `/x/y`.
  normalizedPath(a) == normalizedPath(b)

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
  ## names it is the durable copy; the next write renames the file into place.
  ## When the records cannot be read, leave every pending file for that write,
  ## and also one whose own record does not open here: a command may seal an
  ## entry to a group this machine is not in.
  var named, opened, recorded = initHashSet[string]()
  try:
    recorded = splitRecordIds(repo)
    for ent in loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg):
      opened.incl(ent.id)
      if ent.hash.len > 0:
        named.incl(ent.id & "\t" & ent.hash)
  except CatchableError:
    return
  for pend in paths:
    let id = pendingId(pend)
    if not fileExists(pend) or (id in recorded and id notin opened):
      continue
    if id & "\t" & vaultDigest(pend) notin named:
      try: removeFile(pend) except CatchableError: discard

proc publishAll(repo: string, cfg: GpgConfig, ids: seq[string]) =
  ## Give payloads their live names, once the records that name them are down.
  for id in ids:
    let dest = crypto.blobPath(repo, cfg, id)
    let pend = dest & ".pending"
    if fileExists(pend):
      publishPending(pend, dest)
      syncPath(dest)
  if ids.len > 0:
    syncParentDir(crypto.blobPath(repo, cfg, ids[0]))

proc addOneFile(repo, absPath: string, cfg: GpgConfig, noGitignore: bool,
                entries: var seq[VaultEntry], deks: var DekTable) =
  ## Encrypt one file under a fresh data key and append the entry. Shared by
  ## `add` and `addDir` so a new file in a sealed vault is v6 from the start.
  ##
  ## The payload gets its pending name, as in `seal`: with no record yet, one
  ## under its live name would be an orphan for as long as nobody runs `gc`.
  ## `addFiles` gives it the live one.
  for e in entries:
    if samePath(resolvePath(cfg, e.path), absPath):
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
  let recipients = recipientsFor(cfg, storedPath)
  # A group may have a legacy key file even when new entries use records.
  let keyTmp = groupKeysPath(repo, cfg, groupId(recipients)) & ".tmp"
  if symlinkExists(keyTmp):
    nvRaise(&"FATAL: refusing to write {keyTmp}")
  trackGitignore(repo, absPath, storedPath, cfg, noGitignore)
  let id = genId()
  let pend = crypto.blobPath(repo, cfg, id) & ".pending"
  let key = newDek(cfg)
  let hash = encryptWithDekHash(cfg, key, absPath, pend)
  deks[id] = key
  entries.add((id, storedPath, hash, ekFile, sha256sum(absPath)))
  nvEcho(&"  {storedPath}")

proc keysForWrite(repo: string, cfg: GpgConfig, verified: DekTable): DekTable =
  ## A record can authorize a new signature. A key file can only help read
  ## old ciphertext. Never reload either source over a verified snapshot.
  result = verified
  if not recordsNeedSig(cfg):
    for id, key in loadDeksFromKeys(repo, cfg):
      if id notin result:
        result[id] = key

proc legacyKeys(repo: string, cfg: GpgConfig, entries: openArray[VaultEntry],
                known: DekTable): HashSet[string] =
  ## Identify legacy rows without letting their unsigned keys reach a writer.
  if not recordsNeedSig(cfg): return
  var loaded = false
  var keys: DekTable
  for entry in entries:
    if entry.id notin known:
      if not loaded:
        keys = loadDeksFromKeys(repo, cfg)
        loaded = true
      if entry.id in keys:
        result.incl(entry.id)

proc requireRecordKeys(ids: HashSet[string]) =
  if ids.len > 0:
    nvRaise("FATAL: an entry depends on a data key from an unsigned key file.\n" &
            "  Run 'nimvault seal --force' on the complete vault to create " &
            "signed data keys first.")

proc addFiles(repo: string, cfg: GpgConfig, vlog: VaultLog,
              files: seq[string], noGitignore: bool): seq[VaultEntry] =
  ## Encrypt `files`, write their records and publish the payloads. Returns
  ## the new entries. A failure leaves nothing behind that no record names.
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var entries = meta.entries
  var deks = keysForWrite(repo, cfg, meta.deks)
  let known = entries.len
  readyToWrite(repo, cfg, vlog)
  try:
    for path in files:
      addOneFile(repo, path, cfg, noGitignore, entries, deks)
    saveManifestKeep(repo, entries, cfg, envelope = true, knownDeks = deks,
                     haveDeks = true,
                     changed = some(entries[known .. ^1].mapIt(it.id)))
  except CatchableError:
    discardPendingUnlessRecorded(repo, cfg, entries[known .. ^1].mapIt(
      crypto.blobPath(repo, cfg, it.id) & ".pending"))
    raise
  result = entries[known .. ^1]
  publishAll(repo, cfg, result.mapIt(it.id))
  for e in result:
    noteBlob(repo, e.id, e.hash)
  persistDeks(repo, cfg, deks, entries)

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
  let pend = crypto.blobPath(repo, cfg, id) & ".pending"
  let key = newDek(cfg)
  try:
    let hash = encryptWithDekHash(cfg, key, absPath, pend)
    let entry = (id, storedPath, hash, ekFile, sha256sum(absPath))
    saveAppendRecord(repo, cfg, entry, key)
  except CatchableError:
    # The fragment is the last thing written, so nothing names the payload.
    try: removeFile(pend) except CatchableError: discard
    raise
  publishAll(repo, cfg, @[id])
  noteBlob(repo, id, vaultDigest(crypto.blobPath(repo, cfg, id)))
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
  let inPath = readBlob(repo, cfg, e.id, e.hash)
  if inPath.len == 0:
    if e.hash.len > 0:
      stderr.writeLine &"FATAL: integrity check failed for {e.path}"
      nvRaise("  The vault blob may have been tampered with.")
    nvRaise(&"FATAL: vault blob missing: {crypto.blobPath(repo, cfg, e.id)}")
  if not fileExists(inPath):
    nvRaise(&"FATAL: vault blob missing: {inPath}")
  if e.hash.len > 0:
    let actualHash = vaultDigest(inPath)
    if actualHash != e.hash:
      stderr.writeLine &"FATAL: integrity check failed for {e.path}"
      stderr.writeLine &"  Expected: {e.hash}"
      stderr.writeLine &"  Actual:   {actualHash}"
      nvRaise("  The vault blob may have been tampered with.")
  elif requireSig:
    stderr.writeLine &"FATAL: missing blob hash for {e.path} (v1 manifest)"
    nvRaise("  Pass --allow-unsigned to accept unsigned vaults.")

proc checkedCipher(repo: string, cfg: GpgConfig, e: VaultEntry,
                   requireSig: bool): string =
  ## Use the bytes that match the signed record even if a name changes.
  assertBlobMatches(repo, cfg, e, requireSig)
  let inPath = readBlob(repo, cfg, e.id, e.hash)
  result = readVaultBytes(inPath)
  if e.hash.len > 0 and sha256sumBytes(result) != e.hash:
    stderr.writeLine &"FATAL: integrity check failed for {e.path}"
    nvRaise("  The vault blob may have been tampered with.")

proc snapshotBlob(repo: string, cfg: GpgConfig, e: VaultEntry,
                  requireSig: bool): BlobSnapshot =
  ## Parallel processes read independent copies from the private directory.
  let cipher = checkedCipher(repo, cfg, e, requireSig)
  result.work = privateWorkDir()
  result.path = result.work / (e.id & cfg.blobExt)
  try:
    writePrivateFile(result.path, cipher)
  except CatchableError:
    discardSnapshot(result)
    raise

proc misnamedLine(m: tuple[name, id: string]): string =
  &"the record {EntryDirName}/{shown(m.name)} holds the entry {m.id}. A " &
    "record is named after its entry, so this one does not count"

proc warnSkips(meta: ManifestMeta) =
  ## Unsigned fragments and misnamed records are not entries. Say so on the
  ## paths that would otherwise materialise them.
  for s in meta.skippedAppends:
    stderr.writeLine("warning: " & s.msg)
  for m in meta.misnamed:
    stderr.writeLine("warning: " & misnamedLine(m))

proc restoreProblems(repo: string, cfg: GpgConfig, entries: seq[VaultEntry],
                     deks: DekTable, requireSig: bool): Table[string, string] =
  ## Why a payload would not give its plaintext back, by entry id. Each one is
  ## decrypted in memory and compared with the plaintext hash its record
  ## states: a payload that matches its record can still be under a key that
  ## does not open it.
  var ready: seq[VaultEntry] = @[]
  for e in entries:
    if e.hash.len == 0 or
       resolveBlob(repo, cfg, e.id, e.hash, promote = false).len == 0:
      result[e.id] = "its payload is missing, or is not the one the record names"
    else:
      ready.add(e)
  let inBand = cfg.signaturesInBand and ready.anyIt(not deks.hasKey(it.id))
  let signers = if inBand: vaultSigners(cfg) else: @[]
  let batchSize = gpgParallelism()
  for first in countup(0, ready.high, batchSize):
    let batch = ready[first .. min(first + batchSize - 1, ready.high)]
    var snaps: seq[BlobSnapshot] = @[]
    var works: seq[string] = @[]
    try:
      var jobs = startAll(batch.len, proc (i: int): Drain =
        let e = batch[i]
        snaps.add(snapshotBlob(repo, cfg, e, requireSig))
        if not deks.hasKey(e.id):
          return Drain(p: decryptStream(cfg, snaps[^1].path), outFd: -1, keep: true)
        works.add("")
        Drain(p: decryptWithDekStream(cfg, deks[e.id], snaps[^1].path, works[^1]),
              outFd: -1, keep: true))
      drain(jobs)
      for k, e in batch:
        var problem = decryptFailure(e, jobs[k])
        if problem.len == 0 and deks.hasKey(e.id):
          problem = dekStatusProblem(cfg, jobs[k].err)
        if problem.len == 0 and inBand and not deks.hasKey(e.id):
          problem = inBandProblem(e, jobs[k].err, requireSig, signers)
        if problem.len == 0 and e.contentHash.len > 0 and
           sha256sumBytes(jobs[k].output) != e.contentHash:
          problem = "its payload opens to something else than the record says"
        burnString(jobs[k].output)
        if problem.len > 0:
          result[e.id] = problem
    finally:
      for snap in snaps.mitems:
        discardSnapshot(snap)
      for work in works:
        discardPrivate(work)

when defined(nimvaultTest):
  ## Test seam: run after the history of an entry was read.
  var unsealHistoryReadHook*: proc(destPath: string) {.closure.}

proc holdsEdit(repo: string, cfg: GpgConfig, e: VaultEntry,
               dest, sealed: string, requireSig: bool): bool =
  ## Whether the file at `dest` says something no seal stored, which the sealed
  ## copy with the digest `sealed` would write over. What an earlier seal stored
  ## is no edit. A symbolic link is replaced, and the file it points to stays.
  proc onDisk(): string =
    if symlinkExists(dest) or not fileExists(dest): ""
    else: vaultDigest(dest)
  try:
    let found = onDisk()
    if found.len == 0 or found == sealed:
      return false
    if not sealedBefore(repo, cfg, e.id, found, verifySig = requireSig,
                        checkPresent = true):
      return true
    when defined(nimvaultTest):
      if unsealHistoryReadHook != nil:
        unsealHistoryReadHook(dest)
    # The history takes a while to read. What was written meanwhile is an edit.
    onDisk() notin [found, sealed, ""]
  except CatchableError:
    # Nothing shows that the vault has what a file it cannot read says.
    true

proc keptLines(kept: seq[string]): string =
  ## What `unseal` left alone, and the two ways on.
  result = &"  kept {kept.len} file(s) with an edit that no seal stored:\n"
  for path in kept:
    result.add(&"    {path}\n")
  result.add("  `nimvault seal PATH` takes the file on disk, " &
             "`nimvault unseal --overwrite PATH` the sealed copy")

proc unseal*(repo: string, cfg: GpgConfig, allowUnsigned = false,
             only: seq[string] = @[]): seq[string] {.discardable.} =
  ## Decrypt tracked entries back to their target paths. With no selector this
  ## restores the whole vault; with one it restores only what was named.
  ##
  ## The sealed copy goes over what is on disk. With `cfg.keepEdits` a file
  ## with an edit that no seal stored stays as it is, and its path is returned.
  ##
  ## The selective form exists because all-or-nothing forces the caller to
  ## express any partial restore somewhere else. A machine that should hold a
  ## subset of the vault otherwise has to model that split in whatever tool
  ## sits above this one, which is both duplicated and invisible from here.
  let lk {.used.} = acquire(repo)
  guardRead(repo, cfg, allowUnsigned)
  let requireSig = not allowUnsigned
  let meta = loadManifestMeta(repo, verifySig = requireSig, cfg = cfg,
                              checkPresent = true)
  warnSkips(meta)
  let allEntries = meta.entries
  if meta.unparsed > 0:
    nvRaise(&"FATAL: {meta.unparsed} record(s) open but hold no entry this " &
            "version can read.\n  Refusing to unseal part of the vault; run " &
            "`nimvault check`.")
  for m in meta.misnamed:
    if not allEntries.anyIt(it.id == m.id):
      nvRaise(&"FATAL: the entry {m.id} has no record of its own.\n" &
              "  Refusing to unseal part of the vault; run `nimvault check`.")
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
  refuseTwins(cfg, entries)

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
  refuseTracked(repo, cfg, entries)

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

  template settle(e: VaultEntry, sp: StagedPath, job: Drain,
                  hash: var OutputHash) =
    ## Place the staged file, or leave the one on disk. The comparison comes
    ## last, so an edit made while the vault was read counts as well.
    if cfg.keepEdits and holdsEdit(repo, cfg, e, sp.destPath,
                                   finishOutput(hash), requireSig):
      result.add(e.path)
    else:
      placeStaged(sp, job)
      inc placed
      nvEcho(&"  {e.path}")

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
        var hash = beginOutput()
        var jobs = @[Drain(p: decryptWithDekStream(cfg, deks[e.id], snap.path, work),
                           outFd: sp.fd, hash: addr hash)]
        drain(jobs)
        var problem = decryptFailure(e, jobs[0])
        if problem.len == 0:
          problem = dekStatusProblem(cfg, jobs[0].err)
        if problem.len > 0:
          refuse(problem)
        assertBlobMatches(repo, cfg, e, requireSig)
        settle(e, sp, jobs[0], hash)
      finally:
        discardStaged(sp)
        discardSnapshot(snap)
        discardPrivate(work)

    for first in countup(0, direct.high, batchSize):
      let batch = direct[first .. min(first + batchSize - 1, direct.high)]
      var sps: seq[StagedPath] = @[]
      var snaps: seq[BlobSnapshot] = @[]
      var hashes = newSeqWith(batch.len, beginOutput())
      try:
        for e in batch:
          sps.add(stageBeside(resolvePath(cfg, e.path), cfg))
        var jobs = startAll(batch.len, proc (i: int): Drain =
          var snap = snapshotBlob(repo, cfg, batch[i], requireSig)
          snaps.add(snap)
          Drain(p: decryptStream(cfg, snap.path),
                outFd: sps[i].fd, hash: addr hashes[i]))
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
          settle(e, sps[k], jobs[k], hashes[k])
      finally:
        for sp in sps:
          discardStaged(sp)
        for snap in snaps.mitems:
          discardSnapshot(snap)

  warnUnignored(cfg, entries)
  nvEcho(&"\nUnsealed {placed} file(s).")
  if result.len > 0:
    stderr.writeLine(keptLines(result))

proc noteUnopened(n: int, command: string) =
  ## A machine in one wrap group cannot do anything about the records of the
  ## others, and has to say that they stayed as they were.
  if n > 0:
    stderr.writeLine(&"  {n} record(s) do not open with this machine's secret " &
                     &"keys and stay as they are;\n  run `{command}` on a " &
                     "machine that opens them too")

const OldReaderNote =
  "A recipient that was removed keeps the data keys it has seen and still " &
  "opens those payloads.\n`nimvault rotate --rekey` encrypts every payload " &
  "again. Secrets it has read have to be replaced."

proc seal*(repo: string, cfg: GpgConfig, force = false,
           only: seq[string] = @[], refuseEdited = false) =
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
  ## A change to the recipient, a wrap rule or the signer does not re-encrypt a
  ## payload that sits under its own data key: such a payload names no
  ## recipient and carries no signature. Its record is written again, to the
  ## recipients and under the signer the configuration now names, and only when
  ## those are not the ones the record states. A payload with no data key has
  ## the old recipient inside it, and a payload the other backend wrote cannot
  ## be opened by this one; those are re-encrypted.
  ##
  ## `refuseEdited` stops when a file on disk is not the one the vault holds:
  ## `rotate --rekey` is asked for new keys and not for new contents.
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
  warnSkips(meta)
  let entries = meta.entries
  let selective = only.len > 0
  let selected = if selective: selectSealEntries(cfg, entries, only)
                 else: entries
  if not selective:
    refuseTwins(cfg, entries)
  if entries.len == 0:
    if splitRecordIds(repo).len > 0 or appendRecordIds(repo).len > 0:
      nvRaise("FATAL: no records this identity can open.\n" &
              "  Refusing to treat the vault as empty (unread wrap groups stay).")
    # Still drop the data keys this identity can open. A key no payload on disk
    # needs is one more thing that opens old ciphertext.
    if keyFiles(repo, cfg).len > 0:
      readyToWrite(repo, cfg, vlog)
      discard retireKeyFiles(repo, cfg)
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
  refuseTracked(repo, cfg, selected)

  # No recorded key means a v4 or older manifest, or a stub that is gone. A
  # machine that only a wrap rule names cannot open the stub. It knows nothing
  # about the settings of the vault as a whole and goes by what each record
  # states, or it would take every seal for the first one after a change.
  let currentKey = sealKey(cfg)
  let keyMoved = not meta.stubUnread and meta.sealKey != currentKey
  if selective and keyMoved:
    nvRaise("FATAL: selected seal requires unchanged recorded encryption settings.\n" &
            "  A vault-wide migration or key rotation requires an explicit full seal.")
  let moved = keyMoved or meta.partial
  let stale = staleWraps(cfg, selected, meta.wraps, moved)
  # A rowless stub that says what holds now. `partial` stays for as long as
  # some record neither states its settings nor opens here.
  let partial = meta.unopened > 0 and (keyMoved or meta.partial)
  let split = hasSplitEntries(repo)
  let restub = not selective and not meta.stubUnread and
    (keyMoved or partial != meta.partial or (split and meta.rows))

  # Format v6: each payload is encrypted under its own data key, and the data
  # key travels in the entry's record, encrypted to the recipients. Adding a
  # machine or rotating a recipient key then rewrites records and leaves every
  # payload alone, instead of re-encrypting the whole vault.
  #
  # A fresh key per re-encryption rather than a reused one: a key that never
  # outlives the bytes it protects is the cheaper thing to reason about.
  var deks = keysForWrite(repo, cfg, meta.deks)

  let legacy = legacyKeys(repo, cfg, selected, meta.deks)
  if selective and not split:
    requireRecordKeys(legacy)
  var plainHashes = initTable[string, string]()
  var todo: seq[VaultEntry] = @[]
  var waiting, edited: seq[string] = @[]
  for e in selected:
    let ph = sha256sum(resolvePath(cfg, e.path))
    plainHashes[e.id] = ph
    let blob = resolveBlob(repo, cfg, e.id, e.hash, promote = false)
    let name = if blob.endsWith(".pending"): blob[0 ..< blob.len - ".pending".len]
               else: blob
    if name != blob:
      # An earlier command wrote the record that names these bytes and stopped
      # before it renamed them. They get their name first, also when the entry
      # is sealed again: its new ciphertext takes the pending name, and until
      # the new record stands these bytes are the only copy.
      waiting.add(e.id)
    if e.contentHash.len > 0 and e.contentHash != ph:
      edited.add(e.path)
    if force or e.id in legacy or e.contentHash.len == 0 or e.contentHash != ph:
      todo.add(e)
    elif blob.len == 0 or e.hash.len == 0 or not fileExists(blob):
      # The plaintext matches and no intact payload is there: one that was
      # deleted or damaged must not survive as a skipped entry.
      todo.add(e)
    elif moved and (not deks.hasKey(e.id) or not name.endsWith(cfg.blobExt)):
      # The settings moved and this payload depends on them: with no data
      # key the old recipient is inside the blob, and a blob of the other
      # backend is one this backend cannot open.
      todo.add(e)
  if refuseEdited and edited.len > 0:
    nvRaise(&"FATAL: {edited.len} file(s) on disk are not what the vault holds:\n  " &
            edited.mapIt(shown(it)).join("\n  ") &
            "\n  `nimvault seal` keeps what is on disk, `nimvault unseal " &
            "--overwrite` takes what the vault holds. Run one of them first.")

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

  # Drop keys for entries that are gone, so a key file does not accumulate the
  # means to read blobs nobody kept.
  var gone: seq[string] = @[]
  if not selective:
    var live = initHashSet[string]()
    for e in entries:
      live.incl(e.id)
    for id in deks.keys:
      if id notin live:
        gone.add(id)
    for id in gone:
      deks.del(id)

  # The manifest is encrypted and signed, so writing it is itself a rewrite: a
  # seal that changed nothing would still leave one modified file behind and a
  # fresh signature over identical content. Leave it alone when it already
  # says exactly this.
  if todo.len == 0 and stale.len == 0 and waiting.len == 0 and not restub:
    if selective:
      discard
    elif split:
      if spentKeyFiles(repo, cfg).len > 0:
        readyToWrite(repo, cfg, vlog)
        discard retireKeyFiles(repo, cfg)
    elif gone.len > 0:
      readyToWrite(repo, cfg, vlog)
      saveDeksGrouped(repo, cfg, deks, groupOf, recipsOf)
    for e in entries:
      if e.hash.len > 0:
        noteBlob(repo, e.id, e.hash)
    if selective:
      nvEcho(&"\nNothing to seal; {selected.len} selected file(s) already current.")
    else:
      nvEcho(&"\nNothing to seal; {entries.len} file(s) already current.")
      noteUnopened(meta.unopened, "nimvault seal")
    return

  # New ciphertext goes to `<id>.gpg.pending`. The live blob stays until the
  # record that names the new bytes and the new data key is durable. A crash
  # or a refused record write must not replace the blob the old record still
  # vouches for. `rename` is not `renameOver`: a failed rename must leave the
  # pending file in place once the record names it.
  readyToWrite(repo, cfg, vlog)
  publishAll(repo, cfg, waiting)
  var pendingHash = initTable[string, string]()
  var pendingPaths: seq[string] = @[]
  var sealedEntries: seq[VaultEntry] = @[]
  try:
    for e in todo:
      let inPath = resolvePath(cfg, e.path)
      let pend = crypto.blobPath(repo, cfg, e.id) & ".pending"
      pendingPaths.add(pend)
      if selective and not split:
        # Combined records do not carry data keys. Keep the existing
        # encryption mode so every committed state can open its payload.
        let key = deks.getOrDefault(e.id)
        if key.len > 0:
          pendingHash[e.id] = encryptWithDekHash(cfg, key, inPath, pend)
        else:
          pendingHash[e.id] = encryptFileHash(cfg, recipsOf[groupOf[e.id]],
                                               inPath, pend)
      else:
        let key = newDek(cfg)
        pendingHash[e.id] = encryptWithDekHash(cfg, key, inPath, pend)
        deks[e.id] = key
      syncPath(pend)
      nvEcho(&"  {e.path}")

    # Blob + plaintext content hashes; v4 manifest enables fast status without GPG
    for e in entries:
      if e.id in pendingHash:
        sealedEntries.add((e.id, e.path, pendingHash[e.id], e.kind,
                           plainHashes[e.id]))
      else:
        sealedEntries.add(e)

    if selective and split:
      var ids = initHashSet[string]()
      for e in selected:
        ids.incl(e.id)
      saveSplitEntries(repo, cfg, sealedEntries.filterIt(it.id in ids), deks, stale)
    elif selective:
      saveManifest(repo, sealedEntries, cfg, meta.sealKey,
                   envelope = meta.envelope, splitEntries = false)
    else:
      saveManifest(repo, sealedEntries, cfg, currentKey, envelope = true,
                   knownDeks = deks, haveDeks = true, rewrap = stale,
                   partial = partial)
  except CatchableError:
    discardPendingUnlessRecorded(repo, cfg, pendingPaths)
    raise
  publishAll(repo, cfg, todo.mapIt(it.id))
  # The blob-index is plaintext and says what is on disk now.
  for e in sealedEntries:
    if e.hash.len > 0:
      noteBlob(repo, e.id, e.hash)
  # The records written above carry every data key, so the key files an older
  # version left can go. A selected seal looks only at those of the groups it
  # wrote to. One that has to stay gets the new keys: 0.5.1 to 0.5.3 take the
  # key of a key file over the one in a signed record.
  if not selective:
    discard retireKeyFiles(repo, cfg)
  elif split and todo.len > 0:
    let groups = todo.mapIt(groupOf[it.id]).deduplicate()
    # Only the checked records and the entries just sealed can supersede a
    # key file. Unopened entries still need their copy of the group keys.
    let signedIds = splitRecordIds(repo)
    var recorded: Table[string, RecordKey]
    for e in sealedEntries:
      if e.id in signedIds and (e.id in meta.deks or e.id in pendingHash):
        recorded[e.id] = (e.hash, deks[e.id])
    discard retireKeyFiles(repo, cfg, groups, recorded)
    let left = groups.filterIt(fileExists(groupKeysPath(repo, cfg, it)))
    if left.len > 0:
      saveDeksGrouped(repo, cfg, deks, groupOf, recipsOf, onlyGroups = left)

  let kept = selected.len - todo.len
  if selective:
    nvEcho(&"\nSealed {todo.len} selected file(s); {entries.len - selected.len} not selected.")
  elif kept > 0:
    nvEcho(&"\nSealed {todo.len} file(s), {kept} unchanged.")
  else:
    nvEcho(&"\nSealed {todo.len} file(s).")
  let rewrapped = stale.len - todo.countIt(it.id in stale)
  # A vault that never said what it was sealed under has not changed.
  let known = meta.stubUnread or meta.sealKey.len > 0
  if rewrapped > 0 and known:
    nvEcho(&"Encryption settings changed: {rewrapped} record(s) wrapped " &
           "again, their payloads left as they were.\n" & OldReaderNote)
  elif rewrapped > 0:
    nvEcho(&"{rewrapped} record(s) wrapped again, their payloads left as they " &
           "were: this vault did not say what it was sealed under.")
  elif keyMoved and known and todo.len == 0:
    nvEcho("Encryption settings changed; no record had to be written again.")
  if selective and not split:
    nvEcho("This vault keeps all its entries in one manifest, which each " &
           "change writes whole.\n" &
           (if deks.len > 0: "`nimvault rotate`" else: "`nimvault seal --force`") &
           " gives every entry a record of its own.")
  if not selective:
    noteUnopened(meta.unopened, "nimvault seal")

proc add*(repo, path: string, cfg: GpgConfig, noGitignore = false) =
  ## Add a file by its target path.
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let absPath = toAbs(cfg, path)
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
  let last = addFiles(repo, cfg, vlog, @[absPath], noGitignore)[0]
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
  let absDirPath = toAbs(cfg, dirPath)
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
  discard addFiles(repo, cfg, vlog, filesToAdd, noGitignore)
  nvEcho(&"\nAdded {filesToAdd.len} file(s) from directory.")

proc remove*(repo, path: string, cfg: GpgConfig) =
  # Mutating command: hold the vault lock so a concurrent nimvault
  # cannot read this manifest, write its own, and drop these entries.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let absPath = toAbs(cfg, path)
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var doomed, rest: seq[VaultEntry] = @[]
  for e in meta.entries:
    if samePath(resolvePath(cfg, e.path), absPath):
      doomed.add(e)
    else:
      rest.add(e)
  if doomed.len == 0:
    nvRaise(&"Not in vault: {path}")
  var deks = keysForWrite(repo, cfg, meta.deks)

  readyToWrite(repo, cfg, vlog)
  for e in doomed:
    let blobPath = findBlob(repo, cfg, e.id)
    let there = fileExists(blobPath)
    removeNoted(blobPath)
    if there:
      nvEcho(&"  Removed .vault/{e.id}{cfg.blobExt}")
    removeNoted(crypto.blobPath(repo, cfg, e.id) & ".pending")
    deks.del(e.id)
    nvEcho(&"  Removed manifest entry: {e.path}")
  saveManifestKeep(repo, rest, cfg, knownDeks = deks, haveDeks = true,
                   changed = some(newSeq[string]()))
  for e in doomed:
    dropEntryRecord(repo, cfg, e.id)
    dropAppendRecord(repo, cfg, e.id)
    forgetBlob(repo, e.id)
  persistDeks(repo, cfg, deks, rest)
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
  guardRead(repo, cfg, allowUnsigned)
  let requireSig = not allowUnsigned
  let meta = loadManifestMeta(repo, verifySig = requireSig, cfg = cfg,
                              checkPresent = true)
  warnSkips(meta)
  let deks = deksForEntries(repo, cfg, meta.entries, meta.deks)
  let absPath = toAbs(cfg, path)
  let found = meta.entries.filterIt(samePath(resolvePath(cfg, it.path), absPath))
  refuseTwins(cfg, found)

  for e in found:
    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      nvRaise("  Possible directory traversal attack.")

    if not isId(e.id):
      nvRaise(&"FATAL: malformed entry id: {e.id}")
    if deks.hasKey(e.id):
      let cipher = checkedCipher(repo, cfg, e, requireSig)
      var plain = decryptWithDekBytesToString(cfg, deks[e.id], cipher)
      try:
        assertBlobMatches(repo, cfg, e, requireSig)
        return move(plain)
      finally:
        burnString(plain)
    var snap = snapshotBlob(repo, cfg, e, requireSig)
    try:
      let plain = decryptToString(cfg, snap.path, verifySig = requireSig,
                                  checkPresent = true)
      assertBlobMatches(repo, cfg, e, requireSig)
      return plain
    finally:
      discardSnapshot(snap)

  for s in meta.skippedAppends:
    if s.path.len > 0 and samePath(resolvePath(cfg, s.path), absPath):
      nvRaise(&"Not in vault: {path}\n  {s.msg}")
  nvRaise(&"Not in vault: {path}")

proc safeMovePath(oldAbs, newAbs: string) =
  ## Move without `moveFile`'s cross-device copy-through-symlink fallback.
  if symlinkExists(oldAbs):
    nvRaise(&"FATAL: refusing source symlink: {oldAbs}")
  if symlinkExists(newAbs):
    nvRaise(&"FATAL: refusing destination symlink: {newAbs}")
  createDir(newAbs.parentDir)
  if replacePath(oldAbs, newAbs) == 0:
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
  let oldAbs = toAbs(cfg, oldPath)
  let newAbs = toAbs(cfg, newPath)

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

  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  var entries = meta.entries
  refuseTwins(cfg, entries.filterIt(samePath(resolvePath(cfg, it.path), oldAbs)))
  var source = -1
  for i, e in entries:
    let there = resolvePath(cfg, e.path)
    if source < 0 and samePath(there, oldAbs):
      source = i
    elif samePath(there, newAbs):
      nvRaise(&"Already in vault: {newStored}")
  if source < 0:
    nvRaise(&"Not in vault: {oldPath}")
  let moving = fileExists(oldAbs) or symlinkExists(oldAbs)
  if moving and fileExists(newAbs) and not sameFile(oldAbs, newAbs):
    # `rename` would replace it, and nothing else may hold what it says.
    nvRaise(&"FATAL: refusing to overwrite {newAbs}")
  if not moving and not fileExists(newAbs):
    nvRaise(&"FATAL: file not found at {oldAbs} or {newAbs}")
  requireRecordKeys(legacyKeys(repo, cfg, [entries[source]], meta.deks))
  let deks = keysForWrite(repo, cfg, meta.deks)
  # The line `add` wrote names the old path.
  trackGitignore(repo, newAbs, newStored, cfg, noGitignore = false)

  readyToWrite(repo, cfg, vlog)
  if moving:
    safeMovePath(oldAbs, newAbs)
    nvEcho(&"  Moved {entries[source].path} -> {newStored}")
  else:
    nvEcho(&"  File already at {newStored}")
  entries[source].path = newStored
  # Records, also where the vault still has one manifest and key files: this
  # machine may not open the key file of the group the entry moves into, and
  # would write it without the keys of that group.
  saveManifestKeep(repo, entries, cfg, envelope = true, knownDeks = deks,
                   haveDeks = true, changed = some(@[entries[source].id]))
  persistDeks(repo, cfg, deks, entries)
  nvEcho(&"  Updated manifest (blob unchanged)")

proc listReport*(repo: string, cfg: GpgConfig): string =
  ## Library-friendly list (no terminal styling). Used by CLI and C ABI.
  ## Only a vault log needs the lock: with a write half done, the files and
  ## the log do not match.
  let lk {.used.} = acquireIf(logEnabled(repo), repo)
  guardRead(repo, cfg)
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

proc loadVaulted(repo: string, cfg: GpgConfig): HashSet[string] =
  ## Absolute paths of vaulted files, as written and resolved. The worktree
  ## walk skips these, so the records are verified: an unsigned record would
  ## otherwise choose which files go unscanned, and so would the record of an
  ## entry that was removed and put back. The stored path itself is not added.
  ## Relative to another root it names a different file in this tree.
  result = initHashSet[string]()
  if repo.len == 0:
    return
  let lk {.used.} = acquireIf(logEnabled(repo), repo)
  guardRead(repo, cfg)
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
  guardRead(repo, cfg)
  let entries = loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  if entries.len == 0:
    return "vault is empty\n"

  result.add "Vault status\n"
  var needDecrypt: seq[VaultEntry] = @[]
  for e in entries:
    let localPath = resolvePath(cfg, e.path)
    let blobPath = readBlob(repo, cfg, e.id, e.hash)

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
          let blobPath = readBlob(repo, cfg, e.id, e.hash)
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

proc dropUnbacked(repo: string, cfg: GpgConfig, meta: var ManifestMeta) =
  ## Take back the fragments whose payload does not give what they say. The
  ## signature of an adopted record vouches for that payload, and an entry that
  ## cannot be opened would stop every later `unseal`.
  let ids = meta.adopted.mapIt(it.id)
  if ids.len == 0:
    return
  let fresh = meta.entries.filterIt(it.id in ids)
  let bad = restoreProblems(repo, cfg, fresh,
                            deksForEntries(repo, cfg, fresh, meta.deks), false)
  for e in fresh:
    if e.id in bad:
      meta.skippedAppends.add((e.id, e.path,
        &"unsigned append fragment {e.id} for {shown(e.path)} was not " &
        "adopted: " & bad[e.id].replace("FATAL: ", "").strip()))
  meta.entries.keepItIf(it.id notin bad)
  meta.adopted.keepItIf(it.id notin bad)

proc rotate*(repo: string, cfg: GpgConfig, rekey = false, adopt = false) =
  ## Re-wrap the data keys to the current recipients, or re-encrypt everything.
  ##
  ## These are different operations, and the difference is the reason v6 exists,
  ## so they are separate flags rather than one command that guesses.
  ##
  ## Default: every record this machine opens, and the stub, is written back to
  ## whoever `.vault/config` now names, under the signer it names. Every payload
  ## is untouched, so adding a machine costs one small file per entry instead
  ## of the whole vault. What that gives is rotation of the *wrapping*: a
  ## recipient key that should no longer open the vault opens nothing that is
  ## sealed from then on. It still opens the payloads whose data keys it has
  ## seen.
  ##
  ## `adopt`: unsigned `.vault/a/` fragments that do not duplicate a signed id
  ## or path are rewritten as signed `.vault/e/` records. Without this flag a
  ## rewrap leaves those fragments unsigned. `seal` does not adopt them either.
  ## A record that already names the current recipients and signer stays as it
  ## is, so a daily adoption of one fragment writes one record.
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
    if publicKeyOnly(cfg):
      nvRaise("FATAL: no secret key; rotate --rekey writes every record again " &
              "and has to read them first.", 3)
    banner("Rekeying vault ...")
    seal(repo, cfg, force = true, refuseEdited = true)
    nvEcho("Every payload this machine opens is encrypted under a fresh data key.")
    return

  banner("Rewrapping data keys ...")
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  var meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg,
                              adoptUnsigned = adopt)
  dropUnbacked(repo, cfg, meta)
  warnSkips(meta)
  let entries = meta.entries
  if entries.len == 0:
    if splitRecordIds(repo).len > 0:
      nvRaise("FATAL: no records this identity can open.\n" &
              "  Refusing to treat the vault as empty (unread wrap groups stay).")
    if meta.skippedAppends.len > 0 and adopt:
      nvRaise("FATAL: no unsigned fragment could be adopted.")
    if meta.skippedAppends.len > 0:
      nvRaise("FATAL: unsigned append fragments are not in the signed manifest.\n" &
              "  Run 'nimvault rotate --adopt' to sign fragments that do not " &
              "duplicate a signed entry.")
    nvEcho("vault is empty")
    return
  requireRecordKeys(legacyKeys(repo, cfg, entries, meta.deks))
  let deks = keysForWrite(repo, cfg, meta.deks)
  if deks.len == 0:
    nvRaise("FATAL: no data keys to rewrap; this vault predates v6.\n" &
            "  Run 'nimvault seal --force' once to move it to v6.")
  let currentKey = sealKey(cfg)
  let keyMoved = not meta.stubUnread and meta.sealKey != currentKey
  var rewrap = initHashSet[string]()
  if adopt:
    rewrap = staleWraps(cfg, entries, meta.wraps, keyMoved or meta.partial)
    for s in meta.adopted:
      rewrap.incl(s.id)
    if rewrap.len == 0:
      nvEcho("no unsigned fragment to adopt")
      return
  else:
    for e in entries:
      rewrap.incl(e.id)
  let enveloped = entries.countIt(deks.hasKey(it.id))
  # With every record under the current recipients and signer, the stub records
  # the seal key that goes with them. Left at the old key, the next seal would
  # take the settings for changed. With an entry that has no data key the old
  # key stays: that payload still names the old recipient, and the next seal
  # has to see the difference to re-encrypt it.
  let key = if enveloped == entries.len: currentKey else: meta.sealKey

  readyToWrite(repo, cfg, vlog)
  for s in meta.adopted:
    nvEcho(&"  adopting {s.id}  {shown(s.path)}")
  # The stub is signed as well. A plain rotate writes it whatever it says, so
  # that a signer can leave the config afterwards.
  saveManifest(repo, entries, cfg, key, envelope = true, knownDeks = deks,
               haveDeks = true, rewrap = rewrap, restub = not adopt,
               partial = meta.unopened > 0 and
                         (meta.partial or key != meta.sealKey))
  publishAll(repo, cfg, meta.adopted.mapIt(it.id))
  persistDeks(repo, cfg, deks, entries)
  if adopt:
    nvEcho(&"\nSigned {meta.adopted.len} fragment(s); {rewrap.len} of " &
           &"{entries.len} record(s) written.")
  else:
    nvEcho(&"\nRewrapped {deks.len} data key(s); {enveloped} of {entries.len} " &
           "entries are enveloped.")
  if meta.stubUnread and not adopt:
    stderr.writeLine("  the combined manifest does not open with this " &
                     "machine's secret keys and keeps its signature")
  noteUnopened(meta.unopened, "nimvault rotate")
  if enveloped < entries.len:
    nvEcho("Entries without a data key still carry the recipient inside the " &
           "blob;\n  'nimvault seal --force' migrates them.")

proc orphans(repo: string, cfg: GpgConfig, meta: ManifestMeta): seq[string] =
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
  ##
  ## A machine that cannot open the combined manifest cannot tell whether that
  ## still lists entries that have no record, so there a payload with no record
  ## is not taken for an orphan.
  var opened = initHashSet[string]()
  var hashes = initHashSet[string]()
  for e in meta.entries:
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
      if vaultDigest(path) notin hashes:
        result.add(path)
      continue
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    let stem = name.rsplit('.', maxsplit = 1)[0]
    # Everything that is not a blob: the manifest, the key files, signatures.
    if stem == "manifest" or stem == KeysFileStem or
       stem.startsWith(KeysFileStem & "."):
      continue
    if stem in live:
      continue
    if meta.stubUnread:
      stderr.writeLine(&"  {shown(name)} has no record here; `nimvault gc` on a " &
                       "machine that opens the combined manifest can tell")
      continue
    result.add(path)

proc orphans*(repo: string, cfg: GpgConfig): seq[string] =
  orphans(repo, cfg,
          loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg))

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

proc stagedPlaintext(repo: string, cfg: GpgConfig,
                     entries: seq[VaultEntry]): seq[string] =
  ## `.nimvault-<id>.tmp` files beside the entries this identity can open.
  ## `unseal` decrypts there before it verifies and renames, so a kill in
  ## between leaves plaintext that nothing tracks. The entries are from a load
  ## that verified: the directories searched are the ones they name.
  var dirs = initHashSet[string]()
  for e in entries:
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

proc stagedPlaintext*(repo: string, cfg: GpgConfig): seq[string] =
  stagedPlaintext(repo, cfg,
                  loadManifest(repo, verifySig = recordsNeedSig(cfg), cfg = cfg))

proc gc*(repo: string, cfg: GpgConfig, dryRun = false) =
  ## Remove blobs no manifest entry points at, half-written payloads, and
  ## plaintext a killed `unseal` staged beside its destination. Holding the
  ## vault lock is what makes every one of those a leftover rather than a
  ## write in progress.
  let lk {.used.} = acquire(repo)
  var vlog = beginLog(repo, cfg)
  defer: closeLog(repo, cfg, vlog)
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  let found = orphans(repo, cfg, meta)
  let staged = stagedPlaintext(repo, cfg, meta.entries)
  if found.len == 0 and staged.len == 0:
    nvEcho("no orphan blobs")
    return
  if found.len > 0:
    banner(&"{found.len} orphan blob(s)")
    if not dryRun and found.anyIt(it.extractFilename in vlog.state):
      readyToWrite(repo, cfg, vlog)
    for path in found:
      let name = path.extractFilename
      nvEcho(&"  {shown(name)}")
      if not dryRun:
        removeNoted(path)
        if isPayload(name):
          forgetBlob(repo, name.splitFile.name)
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
  anchor: string      ## what the files were compared with
  log: bool           ## a vault log was read and compared
  hints: seq[string]  ## what to run, one line for each kind of problem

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

proc hint(r: var CheckResult, text: string) =
  if text notin r.hints:
    r.hints.add(text)

proc problem(r: var CheckResult, text: string) =
  r.problems.add(text)
  r.checked.inc

type CheckedLog = tuple[log: VaultLog, failure: string]
  ## `failure` is what loading the log raised. A log that does not verify,
  ## went back or is gone is a problem to report, not a reason to stop the
  ## rest of the check.

proc logForCheck(repo: string, cfg: GpgConfig): CheckedLog =
  try:
    result.log = loadVaultLog(repo, cfg)
  except CatchableError as e:
    result.failure = e.msg

proc ignoredFiles(repo: string): seq[string] =
  ## The files the vault log speaks for, and those of the log, that git
  ## ignores in this checkout. No other checkout gets them.
  let got = gitCapture(repo, @["ls-files", "-z", "-o", "-i",
                               "--exclude-standard", "--", ".vault"], there = true)
  if got.code != 0:
    return
  for path in splitZ(got.outp):
    let rel = path[min(path.len, ".vault/".len) .. ^1]
    if covered(rel) or (rel.startsWith(LogDirName & "/") and
                        not rel.endsWith(".tmp")):
      result.add(rel)

proc noteLogProblems(repo: string, got: CheckedLog, r: var CheckResult) =
  ## Compare every file the vault log speaks for with the log, payloads
  ## included. A check signs nothing: it says what differs.
  ##
  ## A writer with no secret key leaves unsigned `a/` fragments and their
  ## payloads out of the log. The keyless comparison lets those pass, as the
  ## blob-index did; the keyed check reports them until they are adopted.
  ## Any other file no leaf names is a problem for both.
  if got.failure.len > 0:
    r.problem(got.failure.replace("FATAL: ", "").splitLines().mapIt(
      it.strip()).join(" "))
    return
  if not got.log.enabled:
    return
  r.log = true
  let d = logDrift(got.log, diskState(repo))
  if r.keyless:
    r.checked.inc(got.log.state.len)
  for line in driftLines(d):
    r.problems.add("vault log: " & line)
  if d.contradicts > 0:
    r.hint("`nimvault log` lists what differs from the vault log; " &
           "`nimvault log accept` signs the files as they are")
  if got.log.gap > 0:
    r.problems.add(&"vault log: no entry for write {got.log.gap}; the log of " &
                   "one writer is missing here")
  if not r.keyless:
    for p in d.unlogged:
      r.problems.add(&"vault log: unsigned, not in the log {shown(p)}")
  let ignored = ignoredFiles(repo)
  if ignored.len > 0:
    const most = 5
    r.problems.add(&"git ignores {ignored.len} file(s) of this vault, so no " &
                   "other checkout gets them: " &
                   ignored[0 ..< min(most, ignored.len)].mapIt(shown(it)).join(", ") &
                   (if ignored.len > most: ", ..." else: ""))
    r.hint("`git check-ignore -v .vault/FILE` names the rule that ignores a file")

proc requireSignedLog(repo: string, cfg: GpgConfig, r: var CheckResult) =
  ## For a job that keeps no state: with nothing remembered, a vault whose log
  ## was deleted looks like one that never had any, and `signer = none` in the
  ## config turns every signature into a digest that anybody can write.
  if not logEnabled(repo):
    r.problem("this vault has no vault log")
  elif not recordsNeedSig(cfg):
    r.problem("the vault log is not signed: signer = none")

proc checkVault*(repo: string, cfg: GpgConfig, digests = "",
                 requireLog = false): CheckResult =
  ## Verify payloads against the records this identity can open, and every file
  ## against the vault log when there is one. Nothing is signed, and in a vault
  ## with a log nothing is renamed either.
  ##
  ## With no decrypt key, and only when `--public-only` was set, a vault with a
  ## log is compared with that: its signature takes public keys to verify, so
  ## the comparison detects a plant. Without a log the payload ids are compared
  ## with `.vault/blob-index`. That file is unsigned. A public writer rewrites
  ## it while appending, so a match detects accidental drift (a blob edited or
  ## deleted outside nimvault), not a plant. `--digests` diffs a snapshot taken
  ## outside the change. That is the tamper signal.
  ##
  ## `requireLog` makes a vault with no signed log a problem.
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
  if requireLog:
    requireSignedLog(repo, cfg, result)
  if result.keyless and not explicitPublicOnly(cfg) and recordsNeedSig(cfg):
    result.anchor = "none"
    result.problem(
      "no decrypt key for a signer-configured vault; pass --public-only to " &
      "compare ciphertext drift, and --digests to check for tampering")
    diffDigests(repo, digests, result)
    finishLists(result)
    return

  if result.keyless:
    # Without a log this reads ciphertext and one plaintext list, which takes
    # no lock and no writable runtime directory.
    let lk {.used.} = acquireIf(logEnabled(repo), repo)
    let logged = logForCheck(repo, cfg)
    noteLogProblems(repo, logged, result)
    if logEnabled(repo):
      result.anchor = if recordsNeedSig(cfg): "log" else: "log-unsigned"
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
        result.problem(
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
          result.problem(&"missing blob {id}")
      if index.len == 0 and blobs.len == 0 and nRec == 0 and residue:
        noteGone()
    elif digests.len == 0 and (blobs.len > 0 or nRec > 0):
      result.anchor = "none"
      result.problem("no blob-index and no digest list; cannot check without a key")
    elif blobs.len == 0 and nRec == 0 and residue:
      noteGone()
    elif digests.len > 0:
      result.anchor = "digests"
    if result.changed.len + result.missing.len > 0:
      result.hint("git has the committed payload; `nimvault seal` on a " &
                  "machine with the key writes it again")
    diffDigests(repo, digests, result)
    finishLists(result)
    return

  let lk {.used.} = acquire(repo)
  let logged = logForCheck(repo, cfg)
  # A pending payload gets its live name here only in a vault without a log,
  # and not in one whose log is gone: a record that was put back names an old
  # payload, and a pending file with those bytes would replace the live one.
  let promote = not logEnabled(repo) and logged.failure.len == 0
  var meta: ManifestMeta
  try:
    meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  except NimvaultError as e:
    # The files the log does not vouch for are the ones to look at first.
    noteLogProblems(repo, logged, result)
    if result.problems.len == 0:
      raise
    nvRaise(e.msg & "\n  " & result.problems.join("\n  "), e.code)
  let entries = meta.entries
  result.unopened = meta.unopened
  if meta.unparsed > 0:
    result.problem(&"{meta.unparsed} record(s) open but hold no entry " &
                   "this version can read")
  elif entries.len == 0 and (splitRecordIds(repo).len > 0 or
                             (appendRecordIds(repo).len > 0 and
                              meta.skippedAppends.len == 0)):
    result.problem(UnreadableRecords)
  for m in meta.misnamed:
    result.problem(misnamedLine(m))
    result.hint("a record under another name is a copy; remove it from .vault/e")
  for t in findTwins(cfg, entries):
    result.problems.add(&"two entries name {t.path}: {t.first} and {t.second}")
    result.hint("with the right file on disk, `nimvault rm` takes every entry " &
                "of a path out and `nimvault add` puts it back")
  for s in meta.skippedAppends:
    result.problem(s.msg)
    result.hint("`nimvault rotate --adopt` signs the fragments of a writer " &
                "with no secret key; look at their paths first")
  var known = initHashSet[string]()
  for e in entries:
    known.incl(e.id)
    result.checked.inc
    var blob: string
    try:
      blob = resolveBlob(repo, cfg, e.id, e.hash, promote)
    except NimvaultError as err:
      # An unreadable payload counts as changed. Finish the inventory so
      # the caller sees the checkpoint discrepancy and any other damage.
      result.changed.add(e.id)
      result.problem(err.msg)
      continue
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
    # `resolveBlob` has compared the bytes with the recorded hash.
    if e.hash.len == 0:
      result.problems.add(&"no recorded hash for {e.path} (v1 manifest)")
  # A payload with no record at all is a plant. A record this identity cannot
  # open still names its blob, and check must not fail the wrap group for it.
  # An unsigned append id is not "added": skippedAppends already names it,
  # and the signed entry wins when the path or id collides. The blob-index
  # is not consulted here; it is unsigned.
  var recorded = splitRecordIds(repo)
  for id in appendRecordIds(repo):
    recorded.incl(id)
  for id in payloadFiles(repo).keys:
    if id notin known and id notin recorded:
      result.added.add(id)
      result.problems.add(&"added blob {id} is not in the manifest")
      result.hint("`nimvault gc` removes a payload that no entry names")
  if result.changed.len + result.missing.len > 0:
    result.hint("`nimvault seal` writes a payload again from its plaintext; " &
                "git has the committed one")
  if entries.len > 0 and meta.envelope and keyFiles(repo, cfg).len == 0 and
     not hasSplitEntries(repo) and not hasAppendEntries(repo):
    result.problem("no data-key file; this vault cannot be unsealed")
  noteLogProblems(repo, logged, result)
  diffDigests(repo, digests, result)
  finishLists(result)

proc checkJson*(r: CheckResult): string =
  let node = %*{
    "ok": r.problems.len == 0,
    "keyless": r.keyless,
    "anchor": r.anchor,
    "log": r.log,
    "checked": r.checked,
    "problems": r.problems,
    "manifest": {"added": r.added, "changed": r.changed, "missing": r.missing},
    "digests": {"added": r.digestAdded, "changed": r.digestChanged,
                "missing": r.digestMissing},
  }
  $(node) & "\n"

proc consistentLine(r: CheckResult): string =
  ## What a check with no problem has compared.
  case r.anchor
  of "log":
    &"{r.checked} file(s) match the signed vault log."
  of "log-unsigned":
    &"{r.checked} file(s) match the vault log, which nobody signed (signer = none)."
  else:
    if r.keyless:
      &"{r.checked} blobs match the blob-index (accidental drift only; " &
        "--digests is the tamper check)."
    elif r.log:
      &"{r.checked} entries consistent with the manifest and the vault log."
    else:
      &"{r.checked} entries consistent with the manifest."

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
    result.add consistentLine(r) & "\n"
  else:
    result.add &"The vault is inconsistent: {r.problems.len} problem(s).\n"
    for h in r.hints:
      result.add &"  {h}\n"

proc check*(repo: string, cfg: GpgConfig, digests = "", writeDigests = "",
            asJson = false, requireLog = false): int {.discardable.} =
  ## Terminal check. Exit 2 when anything is inconsistent so a hook or a
  ## continuous-integration job fails rather than reporting and passing.
  ## `--write-digests` snapshots ciphertext hashes even when the diff is not
  ## empty: the file is what is on disk. Text mode still raises, which is
  ## what the library callers and the test suite catch.
  let r = checkVault(repo, cfg, digests, requireLog)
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
    nvRaise((@[&"The vault is inconsistent: {r.problems.len} problem(s)."] &
             r.hints).join("\n  "), 2)
  nvEcho("\n" & consistentLine(r))
  return 0

proc status*(repo: string, cfg: GpgConfig) =
  ## `statusReport` on a terminal, with a colour for each state.
  for line in statusReport(repo, cfg).splitLines():
    let row = line.strip()
    if row.len == 0:
      continue
    if row == "Vault status":
      banner(row)
    elif row.startsWith("[in-sync]"):
      styledEcho fgGreen, line
    elif row.startsWith("[missing]"):
      styledEcho fgYellow, line
    elif row.startsWith("["):
      styledEcho fgRed, line
    else:
      echo line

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

type WhoRow* = tuple[path: string, recipients: seq[string], rule: string,
                     signed: bool]

proc whoRows*(repo: string, cfg: GpgConfig,
             only: seq[string] = @[]): seq[WhoRow] =
  ## Path, recipients, and the wrap rule that selected them.
  ##
  ## With no paths, this reads the manifest and verifies it. An unsigned
  ## fragment that no command has adopted is sealed to somebody as well, so
  ## its path is listed, and marked. With paths, it uses the rules alone, so a
  ## machine that cannot open the vault can still see who a new file would be
  ## sealed to.
  if only.len > 0:
    for raw in only:
      let stored = storePath(cfg, toAbs(cfg, raw), repo)
      let (recips, rule) = wrapMatch(cfg, stored)
      result.add((stored, recips, rule, true))
    return
  let lk {.used.} = acquireIf(logEnabled(repo), repo)
  guardRead(repo, cfg)
  let meta = loadManifestMeta(repo, verifySig = recordsNeedSig(cfg), cfg = cfg)
  for e in meta.entries:
    let (recips, rule) = wrapMatch(cfg, e.path)
    result.add((e.path, recips, rule, true))
  for s in meta.skippedAppends:
    if s.path.len > 0:
      let (recips, rule) = wrapMatch(cfg, s.path)
      result.add((s.path, recips, rule, false))

proc whoReport*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): string =
  ## Recipients that the current wrap rules assign to each entry.
  let rows = whoRows(repo, cfg, only)
  if rows.len == 0:
    return "vault is empty\n"
  for r in rows:
    result.add &"{shown(r.path)}\t{r.recipients.join(\",\")}\t{r.rule}"
    result.add(if r.signed: "\n" else: "\tunsigned\n")

proc whoJson*(repo: string, cfg: GpgConfig, only: seq[string] = @[]): string =
  var entries = newJArray()
  for r in whoRows(repo, cfg, only):
    entries.add(%*{
      "path": r.path,
      "recipients": r.recipients,
      "rule": r.rule,
      "signed": r.signed,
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
  ## The blob has to match the record, open with a key this machine has and
  ## give the file back. Otherwise the plaintext is the only remaining copy,
  ## and deleting it is not a lock.
  ##
  ## Records are verified as `unseal` verifies them. `--allow-unsigned`
  ## accepts missing signatures; a present one must still verify.
  ## Editor backups go only with an entry that is present and matches its
  ## recorded hash; for any other entry the record is the sole evidence that
  ## the backup is a copy of a vaulted file.
  let lk {.used.} = acquire(repo)
  guardRead(repo, cfg, allowUnsigned)
  let meta = loadManifestMeta(repo, verifySig = not allowUnsigned, cfg = cfg,
                              checkPresent = true)
  let entries = meta.entries
  if entries.len == 0:
    nvEcho("vault is empty")
    return
  for e in entries:
    if not isPathSafe(cfg, e.path):
      stderr.writeLine &"FATAL: unsafe path in manifest: {e.path}"
      nvRaise("  Possible directory traversal attack.")
    assertWritePath(cfg, repo, resolvePath(cfg, e.path))
  var there: seq[VaultEntry] = @[]
  for e in entries:
    let local = resolvePath(cfg, e.path)
    if not fileExists(local):
      continue
    if e.contentHash.len == 0 or sha256sum(local) != e.contentHash:
      nvRaise(&"FATAL: {e.path} is modified; seal or restore it before lock")
    let blob = readBlob(repo, cfg, e.id, e.hash)
    if e.hash.len == 0 or not fileExists(blob) or vaultDigest(blob) != e.hash:
      nvRaise(&"FATAL: {e.path} has no intact blob; refusing to delete plaintext")
    there.add(e)
  let bad = restoreProblems(repo, cfg, there,
                            deksForEntries(repo, cfg, there, meta.deks),
                            requireSig = not allowUnsigned)
  for e in there:
    if e.id in bad:
      nvRaise(&"FATAL: {e.path} does not come back from the vault; refusing " &
              "to delete plaintext.\n  " & bad[e.id].replace("FATAL: ", ""))
  var removed = 0
  for e in there:
    let local = resolvePath(cfg, e.path)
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
  if fileExists(cfgPath) or symlinkExists(cfgPath):
    nvRaise(&"FATAL: vault already initialised: {cfgPath}")
  var rec = recipient.strip()
  if rec.len == 0:
    rec = getEnv("NIMVAULT_GPG_RECIPIENT").strip()
  if rec.len == 0:
    nvRaise("FATAL: init needs --recipient or NIMVAULT_GPG_RECIPIENT")
  if '\n' in rec or '\r' in rec:
    nvRaise("FATAL: recipient must be a single line")
  writePrivateFile(cfgPath, &"recipient = {rec}\n")
  keepBytes(repo)
  if not logEnabled(repo) and diskState(repo).len == 0:
    # An empty vault at a path that held another one does not inherit the
    # log checkpoints this checkout remembered for the old vault. With any
    # ciphertext present they stay: files and no log is what a stripped
    # log looks like.
    forgetLog(repo)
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
  #
  # `check` looks at the work tree. With a vault log, a commit that left out a
  # new record, or a file of the log, stops every other checkout, so there
  # `.vault` has to be committed whole.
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
if [ -d .vault/log ] &&
   [ -n "$(git status --porcelain --untracked-files=all -- .vault
           git status --porcelain --ignored -- .vault/log)" ]; then
  echo "nimvault: .vault has changes that are not committed; commit it whole" >&2
  status=1
fi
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
  text.add "manifest:  " & (if enc.len > 0: enc.extractFilename else: "(none)") & "\n"
  # A vault that lost its records and still has a log, or had one here, is
  # not an empty vault.
  if enc.len > 0 or hasSplitEntries(repo) or nAppend > 0 or
     logEnabled(repo) or logRemembered(repo):
    let chk = checkVault(repo, cfg)
    text.add "log:       " & (if chk.log: "ok" elif logEnabled(repo): "not verified"
                              else: "(none)") & "\n"
    if chk.problems.len == 0:
      text.add &"check:     {chk.checked} entries consistent\n"
    else:
      for p in chk.problems:
        problems.add(p)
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

proc doctorJson(info: DoctorInfo): string =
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

proc doctorJson*(repo: string, cfg: GpgConfig): string =
  doctorJson(doctorInfo(repo, cfg))

proc doctor*(repo: string, cfg: GpgConfig, asJson = false): int {.discardable.} =
  ## Returns the exit code. JSON mode prints its one object, whatever it says,
  ## and does not raise, or the caller would print a second one.
  if asJson:
    let info = doctorInfo(repo, cfg)
    stdout.write doctorJson(info)
    if info.problems.len > 0:
      stderr.writeLine(&"doctor: {info.problems.len} problem(s)")
      return 2
  else:
    stdout.write doctorReport(repo, cfg)

# --- Library / C ABI report wrappers (return text, raise NimvaultError, honor nvQuiet) ---

type LogState = tuple[log: VaultLog, drift: LogDrift, mine: string]

proc logState(repo: string, cfg: GpgConfig): LogState =
  ## Holds the lock: a write half done does not match its log.
  let lk {.used.} = acquire(repo)
  result.log = loadVaultLog(repo, cfg)
  if result.log.enabled:
    result.drift = logDrift(result.log, diskState(repo))
    result.mine = localWriter(repo, create = false)

proc logReport*(repo: string, cfg: GpgConfig): string =
  ## The writers of the vault log, their sizes and roots, and every file
  ## under `.vault/` that the log does not match.
  let (log, d, mine) = logState(repo, cfg)
  if not log.enabled:
    return "this vault has no log; `nimvault log init` starts one\n"
  var leaves = 0
  for w in log.writers:
    leaves += w.leaves.len
  result.add(&"vault log {log.epoch}: {log.writers.len} writer(s), {leaves} " &
             &"leaves, {log.state.len} file(s)\n")
  for w in log.writers:
    result.add(&"  {w.writer}  {w.leaves.len} leaves  root " &
               toHexLower(w.root)[0 ..< 16])
    if w.writer == mine:
      result.add("  (this checkout)")
    if w.trailing > 0:
      result.add(&"  ({w.trailing} unsigned at the end)")
    result.add("\n")
  if log.gap > 0:
    result.add(&"  no entry for write {log.gap}: the log of one writer is " &
               "missing here\n")
  for line in driftLines(d):
    result.add("  " & line & "\n")
  for p in d.unlogged:
    result.add(&"  unsigned, not in the log {shown(p)}\n")
  if d.contradicts + d.unlogged.len == 0:
    result.add("every file under .vault matches the log\n")

proc logJson*(repo: string, cfg: GpgConfig): string =
  ## `logReport` for a script: whole roots, and the differences by kind.
  let (log, d, mine) = logState(repo, cfg)
  var writers = newJArray()
  for w in log.writers:
    writers.add(%*{"writer": w.writer, "leaves": w.leaves.len,
                   "root": toHexLower(w.root), "unsigned": w.trailing,
                   "here": w.writer == mine})
  $(%*{"ok": log.enabled and log.gap == 0 and d.contradicts == 0,
       "enabled": log.enabled, "epoch": log.epoch, "writers": writers,
       "files": log.state.len, "gap": log.gap,
       "changed": d.changed, "missing": d.missing, "revived": d.revived,
       "stray": d.stray, "unlogged": d.unlogged}) & "\n"

proc logInit*(repo: string, cfg: GpgConfig, reset = false): int =
  ## Start the vault log from the files on disk. Returns the leaves written.
  ##
  ## A repository that ignores `log/`, as many templates do, would leave the
  ## whole log behind on this machine without a word.
  proc ask(flag: string): tuple[outp: string, code: int] =
    gitCapture(repo, @["check-ignore", flag, "--",
                       ".vault/log/writer/checkpoint"], there = true)
  # With `-v` a rule that takes the path back counts as a match too.
  if ask("-q").code == 0:
    # FILE:LINE:PATTERN, a tab, and the path that was asked about.
    let rule = ask("-v").outp.split('\t')[0]
    nvRaise(&"FATAL: git ignores .vault/log: {shown(rule)}\n" &
            "  Other checkouts would never see the log. Add `!/.vault/log/` " &
            "after that rule.")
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

proc logEndorse*(repo: string, cfg: GpgConfig, writer: string): bool =
  ## Sign an existing checkpoint without changing its history. Return
  ## whether the signature lines changed.
  let lk {.used.} = acquire(repo)
  endorseCheckpoint(repo, cfg, writer)

proc logRepin*(repo: string, cfg: GpgConfig) =
  ## Take the logs and the config as they are now for the starting point of
  ## what this checkout compares later loads with.
  let lk {.used.} = acquire(repo)
  repinLog(repo, cfg)

proc logCommand*(repo: string, cfg: GpgConfig, action: string,
                 paths: seq[string] = @[], dest = "", writer = "",
                 reset = false, asJson = false) =
  ## `nimvault log` on a terminal.
  case action
  of "", "status":
    stdout.write(if asJson: logJson(repo, cfg) else: logReport(repo, cfg))
  of "init":
    let n = logInit(repo, cfg, reset)
    nvEcho(&"Vault log started: {n} file(s) signed.")
  of "accept":
    let signed = logAcceptChanges(repo, cfg, paths)
    for c in signed:
      if c.hash.len > 0:
        nvEcho(&"  signed {shown(c.path)}")
      else:
        nvEcho(&"  signed the removal of {shown(c.path)}")
    nvEcho(&"{signed.len} leaf(s) appended to the vault log.")
  of "endorse":
    if logEndorse(repo, cfg, writer):
      nvEcho(&"Endorsed the checkpoint of vault log {writer}.")
    else:
      nvEcho(&"Vault log {writer} already carries this signature.")
  of "export":
    if dest.len == 0:
      nvRaise("usage: nimvault log export --dir DIR [--writer ID]")
    for d in logExport(repo, cfg, dest, writer):
      nvEcho(d)
  of "repin":
    logRepin(repo, cfg)
    nvEcho("This checkout trusts the vault log and .vault/config as they stand.")
  else:
    nvRaise(&"FATAL: unknown log action `{action}`; use status, init, " &
            "accept, endorse, export or repin")

proc sealReport*(repo: string, cfg: GpgConfig): string =
  seal(repo, cfg)
  "Sealed vault entries.\n"

proc unsealReport*(repo: string, cfg: GpgConfig, allowUnsigned = false,
                   only: seq[string] = @[]): string =
  let kept = unseal(repo, cfg, allowUnsigned, only)
  result = "Unsealed vault entries.\n"
  if kept.len > 0:
    result.add(keptLines(kept) & "\n")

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
