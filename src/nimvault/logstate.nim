## Local checkpoints and writer identities belong to a checkout and a ref.
## The vault lock still covers every ref that shares the checkout.

import std/[os, strformat, strutils]
from ./crypto import ensureOwnerDir, writeAtomic
from ./gpg import nvRaise, readVaultBytes, sha256sumBytes
from ./lock import lockPath
from ./manifest import isSha256
from ./vaultrepo import gitCapture

type LogHome* = object
  base*, dir*: string
  scope: string
  pending: bool

proc stateRoot(): string =
  ## A relative directory would be another one wherever a command is started,
  ## and what this checkout remembers would be gone without a word. The XDG
  ## rules say to ignore one in their variable.
  let forced = expandTilde(getEnv("NIMVAULT_STATE_DIR").strip())
  if forced.len > 0:
    if not forced.isAbsolute:
      nvRaise(&"FATAL: NIMVAULT_STATE_DIR is not an absolute path: {forced}")
    return forced
  let xdg = getEnv("XDG_STATE_HOME")
  if xdg.isAbsolute: xdg / "nimvault"
  else: getHomeDir() / ".local" / "state" / "nimvault"

proc branchKey(repo: string): string =
  ## Ask Git about the vault even in a hook for another repository.
  ## A linked worktree has a gitfile. Git also knows where a reftable
  ## checkout keeps its symbolic references.
  var here = absolutePath(repo)
  while true:
    let marker = here / ".git"
    if dirExists(marker) or fileExists(marker) or symlinkExists(marker):
      break
    let parent = parentDir(here)
    if parent.len == 0 or parent == here:
      return ""
    here = parent
  let head = gitCapture(repo, @["symbolic-ref", "--quiet", "HEAD"], there = true)
  if head.code == 1 and head.outp.len == 0:
    # Keep one history through a detached bisect. A directory per commit
    # would let a backward step discard every remembered checkpoint.
    return sha256sumBytes("HEAD")
  let name = head.outp.strip(chars = {'\r', '\n'})
  const heads = "refs/heads/"
  if head.code != 0 or not name.startsWith(heads) or name.len <= heads.len or
     name.find({'\0', '\r', '\n'}) >= 0:
    nvRaise("FATAL: cannot identify the branch of the vault checkout", 2)
  sha256sumBytes(name)

proc requirePlain(path: string) =
  if symlinkExists(path):
    nvRaise(&"FATAL: symbolic link in local vault log state: {path}", 2)

iterator histories*(base: string): string =
  ## The checkout-wide files and one subdirectory per named or detached ref.
  if dirExists(base):
    if fileExists(base / "pins"):
      yield base
    for kind, path in walkDir(base):
      if isSha256(path.extractFilename):
        if kind != pcDir:
          nvRaise(&"FATAL: invalid vault log state directory: {path}", 2)
        yield path

proc logHome*(repo: string): LogHome =
  let base = stateRoot() / splitFile(lockPath(repo)).name[0 ..< 16]
  let key = branchKey(repo)
  result = LogHome(base: base, dir: base, scope: key)
  let owner = base / "branch"
  requirePlain(base)
  requirePlain(owner)
  requirePlain(base / "pins")
  requirePlain(base / "writer")
  if key.len == 0:
    for path in histories(base):
      if path != base:
        nvRaise("FATAL: vault has branch checkpoints but no Git checkout", 2)
    if fileExists(owner):
      nvRaise("FATAL: vault has branch checkpoints but no Git checkout", 2)
    return

  let scoped = base / key
  requirePlain(scoped)
  requirePlain(scoped / "pins")
  requirePlain(scoped / "writer")
  if fileExists(owner):
    if getFileSize(owner) != 65:
      nvRaise("FATAL: invalid vault log branch binding", 2)
    let bound = readVaultBytes(owner)
    if bound.len != 65 or bound[^1] != '\n' or not isSha256(bound[0 ..< 64]):
      nvRaise("FATAL: invalid vault log branch binding", 2)
    if bound == key & "\n":
      return
  elif dirExists(owner):
    nvRaise("FATAL: invalid vault log branch binding", 2)
  elif fileExists(base / "pins"):
    # Until the first successful verification every branch must meet
    # the old pins. A failed read must never claim them for that branch.
    if dirExists(scoped):
      nvRaise("FATAL: ambiguous checkout and branch checkpoints", 2)
    result.pending = true
    return
  result.dir = scoped

proc requireCurrent*(home: LogHome, repo: string) =
  let current = logHome(repo)
  if home.dir != current.dir or home.scope != current.scope:
    nvRaise("FATAL: the vault branch changed during this command", 2)

proc writeState*(home: LogHome, name, content: string): bool =
  ## A reader may have a read-only home.
  try:
    createDir(parentDir(home.base))
    ensureOwnerDir(home.base)
    if home.dir != home.base:
      ensureOwnerDir(home.dir)
    writeAtomic(home.dir / name, content)
    true
  except CatchableError:
    false

proc bindVerified*(home: LogHome, mustWrite = false) =
  ## Keep the old files in place. One atomic write binds both of them.
  if not home.pending or fileExists(home.base / "branch"):
    return
  if not home.writeState("branch", home.scope & "\n"):
    if mustWrite:
      nvRaise("FATAL: cannot bind the saved vault checkpoints to this branch")
    stderr.writeLine("warning: could not bind the saved vault checkpoints " &
                     "to this branch")
