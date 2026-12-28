## Where `.vault/` lives, which need not be where the plaintext lives.
##
## The long-standing assumption was that the vault sits inside the repository
## you are standing in. That works until the repository is public, which is the
## common case for dotfiles: the ciphertext is then archived forever by anyone
## who clones or forks, and on GitHub it stays fetchable through the fork
## network even after a history rewrite. Rotating a key does not reach it and
## neither does `--rekey`, because both act on the working tree.
##
## Keeping the vault in a separate private repository removes that exposure for
## everything stored from then on. It is a bigger improvement than any feature,
## and it costs nothing at read time: the manifest already stores target paths
## as `~/...`, so entries do not care which repository the blobs came from.
##
## Resolution order, most explicit first:
##
## 1. `--vault DIR`
## 2. `NIMVAULT_VAULT_REPO`
## 3. a `.nimvault` pointer file in the current git repository
## 4. the current git repository, which is the behaviour that predates this

import std/[os, osproc, strutils, strformat, posix, strtabs]
import ./gpg
import ./fsat

const PointerFile* = ".nimvault"

proc gitCapture*(repo: string, args: seq[string],
                 there = false): tuple[outp: string, code: int] =
  ## With `there` git looks for the repository from `repo` on. A hook runs with
  ## variables that name the repository and the index of its own command, which
  ## a scan of that index wants and a question about another tree does not.
  ## Without a git to start the code is 127, as in a shell.
  let env = childEnv()
  if there:
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
                 "GIT_PREFIX"]:
      env.del(name)
  var p: Process
  try:
    p = startProcess("git", args = @["-C", repo, "--no-pager"] & args,
                     env = env, options = {poUsePath})
  except OSError:
    return ("", 127)
  var none = ""
  let got = exchangeProcess(p, none, -1)
  (got.output, got.code)

proc gitRoot*(): string =
  ## `execCmdEx` runs a shell and merges stderr into stdout. `GIT_TRACE=1`
  ## makes `git rev-parse` exit 0 with a trace line on stderr, and the merged
  ## text is no longer a directory. The path is not a user argument, so it
  ## does not need `--`.
  let p = nvSpawn("git", ["rev-parse", "--show-toplevel"], {poUsePath})
  var none = ""
  let got = exchangeProcess(p, none, -1)
  if got.code != 0:
    return ""
  let path = got.output.strip()
  if path.len == 0 or '\n' in path or '\0' in path or not path.isAbsolute or
     not dirExists(path):
    return ""
  path

proc expandUser(p: string): string =
  if p.startsWith("~/"): getHomeDir() / p[2 .. ^1] else: p

proc readPointer*(dir: string): string =
  ## First non-comment line of `<dir>/.nimvault`, or empty.
  ##
  ## The pointer lives in the *content* repository rather than in the vault,
  ## because a vault cannot tell you where to find itself.
  let f = dir / PointerFile
  if not fileExists(f):
    return ""
  for line in lines(f):
    let s = line.strip()
    if s.len == 0 or s.startsWith("#"):
      continue
    if '\0' in s:
      nvRaise("FATAL: .nimvault pointer contains a NUL byte")
    return expandUser(s)
  return ""

when defined(windows):
  proc insideDir(root, path: string): bool =
    ## Compare directory handles so case and short names cannot hide an alias.
    let base = walkDirFd(root)
    if base < 0: nvRaise(&"FATAL: cannot identify content directory: {root}")
    defer: discard posix.close(base)
    var here = normalizedPath(absolutePath(path))
    while here.len > 0:
      let held = walkDirFd(here)
      if held < 0: nvRaise(&"FATAL: cannot identify directory: {here}")
      let same = sameOpenFile(base, held)
      discard posix.close(held)
      if same: return true
      let parent = here.parentDir
      if parent == here: break
      here = parent
else:
  proc canonicalDir(path: string): string =
    var buf: array[4096, char]
    let p = realpath(path.cstring, cast[cstring](addr buf[0]))
    if p.isNil: path.absolutePath else: $cast[cstring](p)

  proc insideDir(root, path: string): bool =
    let r = canonicalDir(root)
    let p = canonicalDir(path)
    p == r or p.startsWith(r & "/")

proc resolveVaultRepo*(cliVault = ""): string =
  ## Directory that owns `.vault/`. Raises when nothing can be resolved, since
  ## every alternative silently operates on the wrong vault.
  var fromPointer = false
  var content = ""
  if cliVault.len > 0:
    result = expandUser(cliVault).absolutePath
  else:
    let env = getEnv("NIMVAULT_VAULT_REPO").strip()
    if env.len > 0:
      if '\0' in env:
        nvRaise("FATAL: NIMVAULT_VAULT_REPO contains a NUL byte")
      result = expandUser(env).absolutePath
    else:
      let here = gitRoot()
      if here.len > 0:
        content = here
        let pointed = readPointer(here)
        if pointed.len > 0:
          result = pointed.absolutePath
          fromPointer = true
        else:
          result = here
      else:
        result = ""

  if result.len == 0:
    nvRaise("FATAL: no vault repository.\n" &
            "  Run inside a git repository, or set NIMVAULT_VAULT_REPO, or " &
            "pass --vault DIR,\n  or add a .nimvault file naming the vault " &
            "repository.")
  if not dirExists(result):
    nvRaise(&"FATAL: vault repository does not exist: {result}")
  when defined(windows):
    if not ownedDir(result):
      nvRaise(&"FATAL: vault repository is not owned by this user: {result}")
  else:
    var st: Stat
    if stat(result.cstring, st) != 0 or not S_ISDIR(st.st_mode):
      nvRaise(&"FATAL: vault repository is not a directory: {result}")
    if st.st_uid != getuid():
      nvRaise(&"FATAL: vault repository is not owned by this user: {result}")
  # A committed `.nimvault` that names this checkout seals to whatever
  # recipient that checkout's config says. The pointer exists to name a
  # private repository outside the tree. `--vault` and the environment
  # variable are explicit and are not refused here.
  if fromPointer and content.len > 0 and insideDir(content, result):
    nvRaise("FATAL: .nimvault points inside this repository.\n" &
            &"  content: {content}\n" &
            &"  pointer: {result}\n" &
            "  Name a private vault repository outside this tree.")

proc sameDir(a, b: string): bool =
  ## git prints the top level with symlinks resolved, and a path given on the
  ## command line need not be. macOS puts the temp dir under /var, a symlink.
  try:
    sameFile(a, b)
  except OSError:
    a == b

proc warnIfRootIsAmbiguous*(vaultRepo, configuredRoot: string) =
  ## `root = repo` means "paths are relative to the repository". With the vault
  ## in its own repository that is ambiguous, and resolving it against the
  ## vault would silently point every entry at the wrong tree.
  if configuredRoot.len == 0 or configuredRoot.isAbsolute:
    return
  let here = gitRoot()
  if here.len > 0 and not sameDir(here, vaultRepo):
    nvRaise("FATAL: `root` is set while the vault lives in another repository.\n" &
            &"  vault:   {vaultRepo}\n" &
            &"  content: {here}\n" &
            "  Relative paths would resolve against the wrong tree. Set `root` " &
            "to an absolute\n  path, or unset it so entries are stored with a " &
            "~/ prefix.")
