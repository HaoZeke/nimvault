## Cross-process lock over one vault.
##
## Every mutating command rewrites the trust root from a copy it read moments
## earlier. Two of them at once is a lost update: both read the same entries,
## both write, and whichever finishes last silently drops the other's work.
##
## Windows keeps the file name stable with deny-delete sharing and holds a
## byte-range lock. A second process opens the same file by volume and index.
## On Unix an `fcntl` write lock complements the process mutex. It keeps
## other processes out. The mutex keeps other threads in this process out:
## POSIX locks are owned by the process, so a second thread's `F_SETLK` would
## succeed while the first still holds the file. The kernel drops the `fcntl`
## lock when the process exits, including on a crash or a kill.
##
## It lives under the runtime directory rather than in `.vault`, so a vault
## checkout never gains an untracked file and a read-only checkout can still be
## locked. Runtime state is per-user and cleared on logout, which is exactly the
## lifetime a lock wants.
##
## Closing any descriptor of the lock file drops every lock this process holds
## on it, so the descriptor stays open until the mutex is about to be released,
## and a moved-from lock must not close descriptor 0.
##
## The runtime directory comes from the environment, and a timer or a system
## unit has another one than a login shell. A `flock` on `.vault` itself, when
## it is there, keeps those apart as well. It leaves nothing behind.

import std/[os, posix, strformat]
import std/locks as thrlocks
import ./gpg
import ./crypto
import ./fsat

when not defined(windows):
  proc flock(fd, op: cint): cint {.importc: "flock", header: "<sys/file.h>".}
  const
    LockEx = 2.cint
    LockNb = 4.cint

type VaultLock* = object
  fd: cint
  dirFd: cint
  vaultFd: cint
  path: string
  owns: bool

var threadGate: thrlocks.Lock
initLock(threadGate)

proc lockDir(): string =
  runtimeBase()

proc lockPath*(repo: string): string =
  ## One lock per vault. `expandFilename` does not resolve symlinks, so two
  ## names for the same directory would otherwise take two locks and both
  ## would write.
  when defined(windows):
    let held = walkDirFd(repo)
    if held < 0:
      nvRaise(&"FATAL: cannot identify vault directory: {repo}")
    defer: discard posix.close(held)
    let id = fileIdentity(held)
    let keySrc = $id.volume & "/" & $id.index
  else:
    var keySrc = expandFilename(repo)
    if dirExists(repo):
      var buf: array[4096, char]
      let p = realpath(repo.cstring, cast[cstring](addr buf[0]))
      if not p.isNil:
        keySrc = $cast[cstring](p)
  let key = sha256sumBytes(keySrc)
  lockDir() / (key & ".lock")

proc closeFd(fd: var cint) =
  if fd >= 0:
    discard close(fd)
    fd = -1

proc dropOwned(l: var VaultLock) =
  if not l.owns:
    l.fd = -1
    l.dirFd = -1
    l.vaultFd = -1
    return
  closeFd(l.fd)
  closeFd(l.vaultFd)
  closeFd(l.dirFd)
  l.owns = false
  thrlocks.release(threadGate)

proc release*(l: var VaultLock) =
  ## Drop the lock. Safe to call twice; the kernel would release on exit anyway.
  dropOwned(l)

proc `=destroy`(l: VaultLock) =
  ## Releasing on scope exit is what lets a command take the lock in one line
  ## without a wrapper block, and it still holds when the body raises.
  ## A moved-from lock has `owns` false, so this does not close descriptor 0.
  ## The descriptor is closed before the mutex: closing it drops every fcntl
  ## lock this process holds on the file.
  if not l.owns:
    return
  if l.fd >= 0:
    discard close(l.fd)
  if l.vaultFd >= 0:
    discard close(l.vaultFd)
  if l.dirFd >= 0:
    discard close(l.dirFd)
  thrlocks.release(threadGate)

proc `=wasMoved`(l: var VaultLock) =
  ## A bitwise reset would leave `fd` at 0 and the destructor would close stdin.
  l.fd = -1
  l.dirFd = -1
  l.vaultFd = -1
  l.owns = false

proc `=copy`(dst: var VaultLock, src: VaultLock) {.error:
  "VaultLock owns a file descriptor; move it or take a new one".}

when not defined(windows):
  proc tryFlock(fd: cint): bool =
    var fl: Tflock
    fl.l_type = F_WRLCK.cshort
    fl.l_whence = SEEK_SET.cshort
    fl.l_start = 0
    fl.l_len = 0        # whole file
    fcntl(fd, F_SETLK, addr fl) != -1

proc takeGate(timeoutMs: int) =
  const stepMs = 50
  var waited = 0
  while not thrlocks.tryAcquire(threadGate):
    if waited >= timeoutMs:
      nvRaise(&"FATAL: vault is locked by another nimvault call " &
              &"(waited {timeoutMs} ms)")
    sleep(stepMs)
    waited += stepMs

proc acquire*(repo: string, timeoutMs = 30_000): VaultLock =
  ## Take the vault lock, waiting up to `timeoutMs` for a holder to finish.
  ##
  ## Waiting rather than failing at once is deliberate: the common contention is
  ## two short commands overlapping, and failing there would push a pointless
  ## retry onto the caller.
  ##
  ## The name is opened with `openat` and `O_NOFOLLOW` from a directory fd, so
  ## a symlink at the lock path is not followed. After `F_SETLK` the inode is
  ## compared with the directory entry: an unlink-and-recreate between the
  ## open and the lock does not count. A `flock` on the directory fd stays
  ## held for the same lifetime, so a later unlink of the lock file does not
  ## let a second nimvault lock a new inode. The kernel drops both when this
  ## process exits.
  ##
  ## The `flock` on `.vault` is taken last. A file system that has none (some
  ## network mounts) is no reason to fail: the other two locks still hold.
  takeGate(timeoutMs)
  var handed = false
  var dirFd: cint = -1
  var fd: cint = -1
  var vaultFd: cint = -1
  try:
    let dir = lockDir()
    ensureOwnerDir(dir)
    let path = lockPath(repo)
    let name = extractFilename(path)
    when defined(windows):
      dirFd = lockParentFd(dir)
      if dirFd < 0:
        nvRaise(&"FATAL: cannot open vault lock directory: {dir}")
      fd = lockFileFd(dirFd, name)
      if fd < 0:
        nvRaise(&"FATAL: cannot open vault lock: {path}")
      var waited = 0
      while true:
        case lockExclusive(fd)
        of 1: break
        of 0:
          if waited >= timeoutMs:
            nvRaise(&"FATAL: vault is locked by another nimvault call (waited {timeoutMs} ms)")
          sleep(50)
          waited += 50
        else:
          nvRaise(&"FATAL: cannot lock {path}")
      if not heldName(dirFd, fd, name.cstring):
        nvRaise(&"FATAL: vault lock was replaced: {path}")
      result = VaultLock(fd: fd, dirFd: dirFd, vaultFd: -1, path: path, owns: true)
      handed = true
    else:
      dirFd = open(dir.cstring, O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC)
      if dirFd < 0:
        nvRaise(&"FATAL: cannot open vault lock directory: {dir}")
      const stepMs = 50
      var waited = 0
      while flock(dirFd, LockEx or LockNb) != 0:
        if waited >= timeoutMs:
          nvRaise(&"FATAL: vault is locked by another nimvault call " &
                  &"(waited {timeoutMs} ms)")
        sleep(stepMs)
        waited += stepMs
      var droppedLink = false
      while true:
        fd = openAt(dirFd, name.cstring,
                    O_RDWR or O_CREAT or O_CLOEXEC or ONoFollow, 0o600.Mode)
        if fd < 0 and errno == ELOOP and not droppedLink:
          discard unlinkAt(dirFd, name.cstring, 0)
          droppedLink = true
          continue
        if fd < 0:
          nvRaise(&"FATAL: cannot open vault lock: {path}")
        if fchmod(fd, 0o600.Mode) != 0:
          nvRaise(&"FATAL: cannot restrict vault lock: {path}")
        if tryFlock(fd):
          var mine, named: Stat
          let same = fstat(fd, mine) == 0 and
                     fstatAt(dirFd, name.cstring, named, AtSymlinkNoFollow) == 0 and
                     sameFile(mine, named) and mine.st_nlink != 0
          if same:
            let vault = repo / ".vault"
            vaultFd = open(vault.cstring,
                           O_RDONLY or ODirectory or ONoFollow or O_CLOEXEC)
            while vaultFd >= 0 and flock(vaultFd, LockEx or LockNb) != 0 and
                  (errno == EWOULDBLOCK or errno == EINTR):
              if waited >= timeoutMs:
                nvRaise(&"FATAL: vault is locked by another nimvault call " &
                        &"(waited {timeoutMs} ms)")
              sleep(stepMs)
              waited += stepMs
            result = VaultLock(fd: fd, dirFd: dirFd, vaultFd: vaultFd,
                               path: path, owns: true)
            fd = -1
            dirFd = -1
            vaultFd = -1
            handed = true
            break
        closeFd(fd)
        if waited >= timeoutMs:
          nvRaise(&"FATAL: vault is locked by another nimvault call " &
                  &"(waited {timeoutMs} ms)")
        sleep(stepMs)
        waited += stepMs
  finally:
    if not handed:
      closeFd(fd)
      closeFd(vaultFd)
      closeFd(dirFd)
      thrlocks.release(threadGate)

proc acquireIf*(needed: bool, repo: string): VaultLock =
  ## The vault lock when `needed`, and otherwise a lock that holds nothing.
  if needed:
    result = acquire(repo)
