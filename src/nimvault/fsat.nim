## Descriptor-relative file calls, and copying a child's output into a
## descriptor.
##
## A write that must stay inside a directory checked once goes through an
## open descriptor for that directory, so a later swap of a component above
## it does not redirect the write. Plaintext from gpg or age arrives on a pipe
## and is copied into a file this process created, so neither tool is handed
## a path to write.

import std/[os, osproc, posix, sysrand, streams, strutils]
import checksums/sha2

proc burnBytes*(p: pointer, n: int) =
  ## Zero `n` bytes at `p`. `volatile` so the C compiler cannot delete the
  ## stores when the buffer is not read again (`memset` / `zeroMem` can be).
  {.emit: """
  {
    volatile unsigned char *b = (volatile unsigned char *)`p`;
    int i;
    if (b != 0 && `n` > 0) {
      for (i = 0; i < `n`; i++) b[i] = 0;
    }
  }
  """.}

proc burnString*(s: var string) =
  ## `prepareMutation` copies a shared or literal buffer first. Zeroing the
  ## literal itself is a write to read-only memory.
  if s.len > 0:
    prepareMutation(s)
    burnBytes(addr s[0], s.len)
  s.setLen(0)

proc writeAll*(fd: cint, data: pointer, len: int): cint =
  ## 0 when every byte landed, else the errno of the write that failed.
  var off = 0
  while off < len:
    let w = posix.write(fd, cast[pointer](cast[int](data) + off), len - off)
    if w < 0:
      if errno == EINTR:
        continue
      return errno
    if w == 0:
      return EIO
    off += w
  0

type OutputHash* = typeof(initSha_256())
  ## Optional running hash of the bytes written from a child's stdout.

proc beginOutput*(): OutputHash =
  initSha_256()

proc finishOutput*(ctx: var OutputHash): string =
  let bytes = ctx.digest()
  for b in bytes:
    result.add(toHex(int(b), 2).toLowerAscii())

proc writeChunk(fd: cint, buf: var openArray[char], n: int,
                hash: ptr OutputHash): cint =
  result = writeAll(fd, addr buf[0], n)
  if result == 0 and hash != nil:
    hash[].update(buf.toOpenArray(0, n - 1))

type Drain* = object
  ## One child whose stdout goes into `outFd` (-1 for none), and into `output`
  ## with `keep`, and whose stderr is kept in `err`.
  p*: Process
  outFd*: cint
  hash*: ptr OutputHash
  keep*: bool
  output*: string
  err*: string
  head*: string    ## first bytes of stdout, at most two
  writeErr*: cint  ## errno of a write to `outFd` that failed, else 0
  code*: int

when defined(windows):
  include ./winfs
  include ./winpipes
else:
  var
    ONoFollow* {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
      ## Refuse a symlink in the final component instead of following it.
    ODirectory* {.importc: "O_DIRECTORY", header: "<fcntl.h>".}: cint
    AtSymlinkNoFollow* {.importc: "AT_SYMLINK_NOFOLLOW", header: "<fcntl.h>".}: cint

  proc openAt*(dirFd: cint, path: cstring, flags: cint): cint
    {.importc: "openat", header: "<fcntl.h>", varargs, sideEffect.}
    ## Pass a `Mode` after `flags` when `flags` holds `O_CREAT`.
  proc mkdirAt*(dirFd: cint, path: cstring, mode: Mode): cint
    {.importc: "mkdirat", header: "<sys/stat.h>", sideEffect.}
  proc renameAt*(oldDirFd: cint, oldPath: cstring, newDirFd: cint,
                 newPath: cstring): cint
    {.importc: "renameat", header: "<stdio.h>", sideEffect.}
  proc unlinkAt*(dirFd: cint, path: cstring, flags: cint): cint
    {.importc: "unlinkat", header: "<unistd.h>", sideEffect.}
  proc fstatAt*(dirFd: cint, path: cstring, st: var Stat, flags: cint): cint
    {.importc: "fstatat", header: "<sys/stat.h>", sideEffect.}

  proc sameFile*(a, b: Stat): bool =
    a.st_dev == b.st_dev and a.st_ino == b.st_ino

  proc cRename(src, dest: cstring): cint {.importc: "rename", header: "<stdio.h>".}

  proc replacePath*(src, dest: string): cint =
    cRename(src.cstring, dest.cstring)

  proc resetFile*(fd: cint): bool =
    posix.lseek(fd, 0, SEEK_SET) >= 0 and posix.ftruncate(fd, 0) == 0

  proc vaultInputFd*(path: string): cint =
    ## Open before checking the type. A FIFO must never wait for a writer.
    if path.len == 0 or '\0' in path: return -1
    result = posix.open(path.cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK or ONoFollow)
    if result < 0: return
    var st: Stat
    if fstat(result, st) != 0 or not S_ISREG(st.st_mode):
      discard posix.close(result)
      result = -1

  proc privateOutput*(path: string): cint =
    ## A planted FIFO must neither block nor take any bytes. Check the
    ## descriptor before changing permissions or truncating its contents.
    let flags = O_WRONLY or O_CLOEXEC or O_NONBLOCK or ONoFollow
    result = posix.open(path.cstring, flags or O_CREAT or O_EXCL, 0o600.Mode)
    if result < 0 and errno == EEXIST:
      result = posix.open(path.cstring, flags)
    if result < 0: return
    var st: Stat
    if fstat(result, st) != 0 or not S_ISREG(st.st_mode) or
       st.st_uid != getuid() or st.st_nlink != 1 or
       fchmod(result, 0o600.Mode) != 0 or not resetFile(result):
      discard posix.close(result)
      result = -1

  proc userOutput*(path: string): cint =
    posix.open(path.cstring, O_WRONLY or O_CREAT or O_TRUNC or O_CLOEXEC, 0o666.Mode)

  proc overwriteFd*(fd: cint) =
    ## Write random bytes over a regular file through `fd`, then flush. Best
    ## effort: a filesystem that keeps old blocks can still recover them.
    var st: Stat
    if fstat(fd, st) != 0 or not S_ISREG(st.st_mode):
      return
    if lseek(fd, 0, SEEK_SET) < 0:
      return
    var left = st.st_size.int
    var buf: array[8192, byte]
    while left > 0:
      let n = min(left, buf.len)
      if not urandom(buf):
        burnBytes(addr buf[0], buf.len)
      if writeAll(fd, addr buf[0], n) != 0:
        break
      left -= n
    discard fsync(fd)

  proc drain*(jobs: var openArray[Drain]) =
    ## Read every child's stdout and stderr to the end, then reap it. Both
    ## streams are read together across all children: a child waiting to write
    ## to a full pipe never exits, whichever pipe it is.
    var open = newSeq[array[2, bool]](jobs.len)
    for i in 0 .. jobs.high:
      open[i] = [true, true]
    var buf: array[65536, char]
    while true:
      var fds: seq[TPollfd] = @[]
      var owner: seq[(int, int)] = @[]
      for i in 0 .. jobs.high:
        if open[i][0]:
          fds.add(TPollfd(fd: jobs[i].p.outputHandle.cint, events: POLLIN))
          owner.add((i, 0))
        if open[i][1]:
          fds.add(TPollfd(fd: jobs[i].p.errorHandle.cint, events: POLLIN))
          owner.add((i, 1))
      if fds.len == 0:
        break
      if poll(addr fds[0], fds.len.Tnfds, -1) < 0:
        if errno == EINTR:
          continue
        for i in 0 .. jobs.high:
          if open[i][0] or open[i][1]:
            jobs[i].p.kill()
            if jobs[i].writeErr == 0:
              jobs[i].writeErr = EIO
        break
      for k in 0 .. fds.high:
        if fds[k].revents == 0:
          continue
        let (i, which) = owner[k]
        let n = posix.read(fds[k].fd, addr buf[0], buf.len)
        if n < 0 and (errno == EINTR or errno == EAGAIN):
          continue
        if n <= 0:
          open[i][which] = false
        elif which == 1:
          let at = jobs[i].err.len
          jobs[i].err.setLen(at + n)
          copyMem(addr jobs[i].err[at], addr buf[0], n)
        else:
          var j = 0
          while jobs[i].head.len < 2 and j < n:
            jobs[i].head.add(buf[j])
            inc j
          if jobs[i].keep:
            let at = jobs[i].output.len
            jobs[i].output.setLen(at + n)
            copyMem(addr jobs[i].output[at], addr buf[0], n)
          if jobs[i].outFd >= 0 and jobs[i].writeErr == 0:
            jobs[i].writeErr = writeChunk(jobs[i].outFd, buf, n, jobs[i].hash)
    for i in 0 .. jobs.high:
      jobs[i].code = jobs[i].p.waitForExit()
      jobs[i].p.close()

  {.emit: """/*INCLUDESECTION*/
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

/* A child can reject the input before the last write. Block SIGPIPE on
   this thread only and take only the signal this write generated. */
static int nv_feed_pipe(int fd, const void *data, int count) {
  sigset_t mask, saved, pending;
  sigemptyset(&mask);
  sigaddset(&mask, SIGPIPE);
  int error = pthread_sigmask(SIG_BLOCK, &mask, &saved);
  if (error) { errno = error; return -1; }
  int rc = -1;
  if (sigpending(&pending) == 0) {
    int queued = sigismember(&pending, SIGPIPE);
    rc = (int)write(fd, data, (size_t)count);
    error = errno;
    if (rc < 0 && error == EPIPE && !queued && sigpending(&pending) == 0 &&
        sigismember(&pending, SIGPIPE) == 1) {
      int signo;
      while (sigwait(&mask, &signo) == EINTR) {}
    }
  } else {
    error = errno;
  }
  pthread_sigmask(SIG_SETMASK, &saved, NULL);
  errno = error;
  return rc;
}
""".}

  proc feedPipe(fd: cint, data: pointer, n: cint): cint
    {.importc: "nv_feed_pipe", nodecl.}

  proc setNonBlock(fd: cint): bool =
    let flags = fcntl(fd, F_GETFL, 0)
    flags >= 0 and fcntl(fd, F_SETFL, flags or O_NONBLOCK) == 0

  proc exchangeProcess*(p: Process, input: var string, outFd: cint = -1,
                        hash: ptr OutputHash = nil):
      tuple[output, err: string, code, writeErr: int] =
    ## Feed `input` to the child while reading both of its pipes. age writes
    ## plaintext before it has read the whole ciphertext, so filling stdin
    ## first and only then reading stdout deadlocks once both pipes are full.
    ## `input` is wiped before this returns: it is a passphrase or a key.
    let inFd = p.inputHandle.cint
    let outPipe = p.outputHandle.cint
    let errPipe = p.errorHandle.cint
    defer: burnString(input)
    if not setNonBlock(inFd) or not setNonBlock(outPipe) or not setNonBlock(errPipe):
      result.writeErr = errno
      p.kill()
      result.code = p.waitForExit()
      p.close()
      return
    var off = 0
    var inOpen = input.len > 0
    var outOpen = true
    var errOpen = true
    if not inOpen:
      streams.close(p.inputStream)
    var buf: array[65536, char]
    while inOpen or outOpen or errOpen:
      var fds: seq[TPollfd] = @[]
      var kind: seq[int] = @[]
      if inOpen:
        fds.add(TPollfd(fd: inFd, events: POLLOUT))
        kind.add(0)
      if outOpen:
        fds.add(TPollfd(fd: outPipe, events: POLLIN))
        kind.add(1)
      if errOpen:
        fds.add(TPollfd(fd: errPipe, events: POLLIN))
        kind.add(2)
      if poll(addr fds[0], fds.len.Tnfds, -1) < 0:
        if errno == EINTR:
          continue
        p.kill()
        if result.writeErr == 0:
          result.writeErr = EIO
        break
      for i in 0 .. fds.high:
        if fds[i].revents == 0:
          continue
        if kind[i] == 0:
          if off >= input.len:
            streams.close(p.inputStream)
            inOpen = false
            continue
          let chunk = min(65536, input.len - off)
          let n = feedPipe(inFd, addr input[off], chunk.cint)
          let problem = errno
          if n < 0 and (problem == EINTR or problem == EAGAIN):
            continue
          if n <= 0:
            if result.writeErr == 0:
              result.writeErr = if n == 0: EPIPE else: problem
            streams.close(p.inputStream)
            inOpen = false
          else:
            off += n
            if off >= input.len:
              streams.close(p.inputStream)
              inOpen = false
        else:
          let n = posix.read(fds[i].fd, addr buf[0], buf.len)
          if n < 0 and (errno == EINTR or errno == EAGAIN):
            continue
          if n <= 0:
            if kind[i] == 1: outOpen = false else: errOpen = false
          elif kind[i] == 2:
            let at = result.err.len
            result.err.setLen(at + n)
            copyMem(addr result.err[at], addr buf[0], n)
          elif outFd >= 0:
            if result.writeErr == 0:
              result.writeErr = writeChunk(outFd, buf, n, hash)
          else:
            let at = result.output.len
            result.output.setLen(at + n)
            copyMem(addr result.output[at], addr buf[0], n)
    result.code = p.waitForExit()
    p.close()

  proc shredRegular*(path: string) =
    ## Overwrite a regular file through an O_NOFOLLOW descriptor, then unlink
    ## it. A symlink is unlinked and not followed. A FIFO is not opened for
    ## write: that open blocks until a reader appears.
    if path.len == 0 or '\0' in path:
      return
    if symlinkExists(path):
      try: removeFile(path) except CatchableError: discard
      return
    let fd = posix.open(path.cstring,
      posix.O_WRONLY or posix.O_CLOEXEC or posix.O_NONBLOCK or ONoFollow)
    if fd >= 0:
      overwriteFd(fd)
      discard posix.close(fd)
    try: removeFile(path) except CatchableError: discard
