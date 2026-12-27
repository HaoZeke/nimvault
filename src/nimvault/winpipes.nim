## Pump both output streams while the input writer feeds its own handle.
## The calling thread joins the writer before wiping the input bytes.

{.emit: """/*INCLUDESECTION*/
typedef struct {
  HANDLE pipe;
  HANDLE worker;
  const unsigned char *input;
  size_t left;
} nv_feed;

static unsigned __stdcall nv_write_input(void *arg) {
  nv_feed *f = (nv_feed *)arg;
  while (f->left) {
    DWORD wrote = 0;
    DWORD want = f->left > 65536 ? 65536 : (DWORD)f->left;
    if (!WriteFile(f->pipe, f->input, want, &wrote, NULL) || !wrote) break;
    f->input += wrote;
    f->left -= wrote;
  }
  CloseHandle(f->pipe);
  return 0;
}

static void *nv_start_input(intptr_t pipe, const void *data, size_t len) {
  nv_feed *f = (nv_feed *)calloc(1, sizeof(nv_feed));
  if (!f) return NULL;
  HANDLE self = GetCurrentProcess();
  if (!DuplicateHandle(self, (HANDLE)pipe, self, &f->pipe, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
    free(f);
    return NULL;
  }
  f->input = (const unsigned char *)data;
  f->left = len;
  f->worker = (HANDLE)_beginthreadex(NULL, 0, nv_write_input, f, 0, NULL);
  if (!f->worker) {
    CloseHandle(f->pipe);
    free(f);
    return NULL;
  }
  return f;
}

static int nv_finish_input(void *arg) {
  nv_feed *f = (nv_feed *)arg;
  if (WaitForSingleObject(f->worker, INFINITE) != WAIT_OBJECT_0) abort();
  int ok = f->left == 0;
  CloseHandle(f->worker);
  free(f);
  return ok;
}
""".}

proc startInput(pipe: int, data: pointer, size: csize_t): pointer
  {.importc: "nv_start_input", nodecl.}
proc finishInput(arg: pointer): cint {.importc: "nv_finish_input", nodecl.}

proc pipeAvail(h: int, avail: var int): bool =
  if h == 0 or h == -1:
    avail = 0
    return false
  var ok: cint
  var n: int32
  {.emit: """
    DWORD a = 0;
    if (!PeekNamedPipe((HANDLE)(intptr_t)`h`, NULL, 0, NULL, &a, NULL)) {
      `ok` = 0;
      `n` = 0;
    } else {
      `ok` = 1;
      `n` = (NI32)a;
    }
  """.}
  avail = n.int
  ok != 0

proc readPipe(h: int, buf: pointer, cap: int): int =
  var got: int32
  var ok: cint
  {.emit: """
    DWORD g = 0;
    if (!ReadFile((HANDLE)(intptr_t)`h`, `buf`, (DWORD)`cap`, &g, NULL)) {
      `ok` = 0;
      `got` = 0;
    } else {
      `ok` = 1;
      `got` = (NI32)g;
    }
  """.}
  if ok == 0: -1 else: got.int

proc sleepMs(ms: uint32) =
  {.emit: "Sleep((DWORD)`ms`);".}

proc handleOf(p: Process, which: int): int =
  let h = if which == 0: p.outputHandle else: p.errorHandle
  cast[int](h)

proc drain*(jobs: var openArray[Drain]) =
  ## Read every child's stdout and stderr to the end, then reap it. A full
  ## pipe must be emptied while the child is still running, or it never
  ## exits. Windows pipes are not pollable, so this peeks each one.
  var open = newSeq[array[2, bool]](jobs.len)
  for i in 0 .. jobs.high:
    open[i] = [handleOf(jobs[i].p, 0) != 0, handleOf(jobs[i].p, 1) != 0]
  var buf: array[65536, char]
  while true:
    var any = false
    var progress = false
    for i in 0 .. jobs.high:
      for which in 0 .. 1:
        if not open[i][which]: continue
        any = true
        let h = handleOf(jobs[i].p, which)
        var avail = 0
        if not pipeAvail(h, avail):
          open[i][which] = false
          continue
        if avail <= 0 and jobs[i].p.peekExitCode != -1:
          # The child may have written and exited between the peek and the
          # exit check. Peek once more before deciding the pipe is done.
          if not pipeAvail(h, avail):
            open[i][which] = false
            continue
        if avail <= 0:
          if jobs[i].p.peekExitCode != -1:
            open[i][which] = false
          continue
        progress = true
        let n = readPipe(h, addr buf[0], min(avail, buf.len))
        if n <= 0:
          open[i][which] = false
          continue
        if which == 1:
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
    if not any: break
    if not progress:
      sleepMs(10)
  for i in 0 .. jobs.high:
    jobs[i].code = jobs[i].p.waitForExit()
    jobs[i].p.close()

proc exchangeProcess*(p: Process, input: var string, outFd: cint = -1,
                      hash: ptr OutputHash = nil):
    tuple[output, err: string, code, writeErr: int] =
  var writer: pointer
  var jobs = [Drain(p: p, outFd: outFd, keep: outFd < 0, hash: hash)]
  defer: burnString(input)
  if input.len > 0:
    writer = startInput(cast[int](p.inputHandle), addr input[0], input.len.csize_t)
    if writer == nil:
      p.kill()
      discard p.waitForExit()
      p.close()
      raise newException(IOError, "cannot feed the child process")
  try:
    streams.close(p.inputStream)
    drain(jobs)
  except CatchableError:
    if p.running: p.kill()
    p.close()
    raise
  finally:
    if writer != nil and finishInput(writer) == 0 and jobs[0].writeErr == 0:
      jobs[0].writeErr = EIO
  result = (jobs[0].output, jobs[0].err, jobs[0].code, jobs[0].writeErr.int)
