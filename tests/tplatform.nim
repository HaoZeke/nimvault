## Exercise the file and process contracts on each release target.

import std/[os, osproc, posix, streams, strutils, tempfiles]
import nimvault/[crypto, fsat, gpg, lock, manifest]

const Chunk = 256 * 1024

proc runProbe(repo: string, busy: bool) =
  try:
    var held = acquire(repo, timeoutMs = 200)
    held.release()
    doAssert not busy, "a second writer acquired a held vault"
  except NimvaultError as err:
    doAssert busy and "locked by another" in err.msg, err.msg
  echo "lock checked"

proc checkChild(repo: string, busy: bool) =
  let child = startProcess(getAppFilename(),
    args = ["probe", repo, $busy], options = {poStdErrToStdOut})
  defer: child.close()
  let code = child.waitForExit(10_000)
  if code == -1: child.kill()
  doAssert code == 0, "lock probe failed: " & $code
  doAssert child.outputStream.readAll().strip() == "lock checked"

proc checkPipes() =
  let p = startProcess(getAppFilename(), args = ["pipes"], options = {})
  var data = repeat('c', Chunk)
  let got = exchangeProcess(p, data)
  doAssert data.len == 0
  doAssert got.code == 0 and got.writeErr == 0
  doAssert got.output == repeat('a', Chunk)
  doAssert got.err == repeat('b', Chunk)

proc checkOutputHash(dir: string) =
  let path = dir / "stream"
  let p = startProcess(getAppFilename(), args = ["pipes"], options = {})
  var hash = beginOutput()
  var data = repeat('c', Chunk)
  withOwnedFd(path, fd):
    let got = exchangeProcess(p, data, fd, addr hash)
    doAssert got.code == 0 and got.writeErr == 0
    doAssert got.err == repeat('b', Chunk) and got.output.len == 0
  let emitted = finishOutput(hash)
  doAssert emitted == sha256sumBytes(repeat('a', Chunk))
  doAssert vaultDigest(path) == emitted
  writePrivateFile(path, "different")
  doAssert vaultDigest(path) != emitted
  echo "PASS: digest covers only the original stdout bytes"

proc checkShortWrite() =
  # The child exits successfully without reading its input. Even a full
  # pipe buffer must not make a truncated request look successful.
  let p = startProcess(getAppFilename(), args = ["close-input"], options = {})
  var pending = repeat('s', 8 * Chunk)
  let got = exchangeProcess(p, pending)
  doAssert pending.len == 0
  doAssert got.code == 0 and got.writeErr != 0
  doAssert got.output.strip() == "reader closed"
  echo "PASS: an early reader exit reports incomplete input"

proc checkFiles(repo: string) =
  let cfg = GpgConfig(root: repo)
  let nested = repo / "two words" / "part"
  let dest = nested / "output"
  createDir(nested)
  let name = storePath(cfg, dest, repo)
  doAssert name == "two words/part/output", name
  doAssert isPathSafe(cfg, name)
  doAssert not isPathSafe(cfg, "../../escape")
  let payload = "one\0two\nthree"
  let named = nested / "caf\u00e9"
  let fd = userOutput(named)
  doAssert fd >= 0
  let written = writeAll(fd, unsafeAddr payload[0], payload.len)
  doAssert posix.close(fd) == 0
  doAssert written == 0 and readFile(named) == payload
  writePrivateFile(dest, payload, sync = true)
  doAssert readFile(dest) == payload
  doAssert readVaultBytes(dest) == payload
  doAssert vaultDigest(dest) == sha256sumBytes(payload)
  let alias = nested / "alias"
  createHardlink(dest, alias)
  var refused = false
  try:
    writePrivateFile(alias, "replacement")
  except NimvaultError:
    refused = true
  doAssert refused
  doAssert readFile(dest) == payload
  doAssert readFile(alias) == payload
  removeFile(alias)
  when defined(posix):
    createSymlink(dest, alias)
    var refusedRead = false
    try:
      discard readVaultBytes(alias)
    except NimvaultError as err:
      refusedRead = "non-regular vault file" in err.msg
    doAssert refusedRead and readFile(dest) == payload
    removeFile(alias)
  writeAtomic(dest, "second")
  doAssert readFile(dest) == "second"
  let moved = nested / "new name"
  renameReplace(dest, moved)
  doAssert not fileExists(dest) and readFile(moved) == "second"
  shredFile(moved)
  doAssert not fileExists(moved)

proc exercise() =
  let dir = createTempDir("vault-platform-", "")
  defer: removeDir(dir)
  putEnv("XDG_RUNTIME_DIR", dir)
  let repo = dir / "sample"
  createDir(repo / ".vault")
  var held = acquire(repo)
  checkChild(repo, true)
  held.release()
  checkChild(repo, false)
  checkFiles(repo)
  checkPipes()
  checkOutputHash(dir)
  checkShortWrite()
  echo "PASS: private writes, hard links, renames, lock lifecycle and full pipes"

case paramCount()
of 0:
  exercise()
of 1:
  if paramStr(1) == "close-input":
    stdin.close()
    echo "reader closed"
    quit(0)
  doAssert paramStr(1) == "pipes"
  stdout.write(repeat('a', Chunk))
  stdout.flushFile()
  stderr.write(repeat('b', Chunk))
  stderr.flushFile()
  doAssert stdin.readAll() == repeat('c', Chunk)
of 3:
  doAssert paramStr(1) == "probe"
  runProbe(paramStr(2), parseBool(paramStr(3)))
else:
  quit("unexpected arguments", 2)
