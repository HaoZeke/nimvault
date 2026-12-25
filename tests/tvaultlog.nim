## Tests for the vault log.
##
## Part 1 needs no key. It checks `tlog`: RFC 9162 hashing against the
## published RFC 6962 roots, the checkpoint and signed-note text, and the
## tlog-tiles layout.
##
## Part 2 drives `vaultlog` through the commands on throwaway vaults, with a
## throwaway GPG home. What a checkout remembers of the logs (its writer id
## and the checkpoints it verified) goes to temp directories named by
## NIMVAULT_STATE_DIR, so a second directory stands in for a second checkout.

import std/[os, osproc, strutils, strformat, tempfiles, tables, sets, algorithm]
import nimvault/[gpg, manifest, commands, crypto, tlog, vaultlog]

# --- Part 1: tlog ---

# The eight-leaf tree used across Certificate Transparency implementations:
# the leaf inputs in hex, and the root over the first 1, 2, ... 8 of them.
const
  EmptyRoot = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  RfcLeaves = [
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
    "606162636465666768696a6b6c6d6e6f"]
  RfcRoots = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]

proc naiveRoot(hashes: seq[string], lo, hi: int): string =
  ## The root over `hashes[lo ..< hi]` as RFC 9162 section 2.1.1 defines it:
  ## the hash of nothing for no leaf, the leaf hash for one, and for more the
  ## node hash of the two parts split at the largest power of two below the
  ## count.
  let n = hi - lo
  if n == 0:
    return parseHexStr(EmptyRoot)
  if n == 1:
    return hashes[lo]
  var k = 1
  while k * 2 < n:
    k = k * 2
  nodeHash(naiveRoot(hashes, lo, lo + k), naiveRoot(hashes, lo + k, hi))

proc sampleLeaves(n: int): seq[string] =
  for i in 0 ..< n:
    result.add("leaf " & $i)

proc hashesOf(leaves: openArray[string]): seq[string] =
  for leaf in leaves:
    result.add(leafHash(leaf))

proc joined(parts: openArray[string]): string =
  for part in parts:
    result.add(part)

proc decodeBundle(data: string): seq[string] =
  ## The entries of a tlog-tiles bundle: each one sits behind its length as a
  ## big-endian uint16.
  var pos = 0
  while pos < data.len:
    doAssert pos + 2 <= data.len, "a bundle ends inside a length prefix"
    let n = (ord(data[pos]) shl 8) or ord(data[pos + 1])
    pos += 2
    doAssert pos + n <= data.len, "a bundle ends inside an entry"
    result.add(data[pos ..< pos + n])
    pos += n

proc tileTable(n: int, want: openArray[string]): Table[string, string] =
  ## The tiles of the tree over `n` sample leaves, by path. The paths are
  ## exactly `want`, every level-0 tile holds its leaf hashes in order, and
  ## every bundle decodes to its leaves.
  let leaves = sampleLeaves(n)
  let hashes = hashesOf(leaves)
  var paths: seq[string] = @[]
  for f in tileFiles(leaves):
    doAssert f.path notin result, &"{n} leaves: {f.path} is written twice"
    result[f.path] = f.data
    paths.add(f.path)
  paths.sort()
  let shown = if paths.len <= 8: $paths else: $paths.len & " paths"
  doAssert paths == sorted(@want), &"{n} leaves give {shown}"
  var t = 0
  while t * 256 < n:
    let lo = t * 256
    let hi = min(n, lo + 256)
    let name = intToStr(t, 3) & (if hi - lo == 256: "" else: ".p/" & $(hi - lo))
    doAssert result["tile/0/" & name] == joined(hashes[lo ..< hi]),
      &"{n} leaves: tile/0/{name} does not hold its leaf hashes in order"
    doAssert decodeBundle(result["tile/entries/" & name]) == leaves[lo ..< hi],
      &"{n} leaves: tile/entries/{name} does not decode to its leaves"
    inc t

block rfcKnownAnswerRoots:
  doAssert toHexLower(treeRoot(newSeq[string]())) == EmptyRoot,
    "the empty tree hashes to SHA-256 of nothing"
  var hashes: seq[string] = @[]
  for i, leaf in RfcLeaves:
    hashes.add(leafHash(parseHexStr(leaf)))
    doAssert toHexLower(treeRoot(hashes)) == RfcRoots[i],
      &"tree of {i + 1} leaves: {toHexLower(treeRoot(hashes))}"
  echo "PASS: treeRoot matches the RFC 6962 roots for 0 to 8 leaves"

block treeRootMatchesTheRecursiveDefinition:
  var hashes: seq[string] = @[]
  for n in 0 .. 70:
    doAssert treeRoot(hashes) == naiveRoot(hashes, 0, n), &"tree of {n} leaves"
    hashes.add(leafHash("leaf " & $n))
  echo "PASS: treeRoot agrees with the recursive definition for 0 to 70 leaves"

block checkpointTextRoundTrips:
  let cp = Checkpoint(origin: "example.invalid/log/0123456789abcdef",
                      size: 1234, root: leafHash("a leaf"))
  let text = checkpointText(cp)
  let root = b64(cp.root)
  doAssert text == "example.invalid/log/0123456789abcdef\n1234\n" & root & "\n",
    text
  let back = parseCheckpoint(text)
  doAssert back.ok, "a checkpoint this module wrote must parse"
  doAssert back.cp.origin == cp.origin and back.cp.size == cp.size and
           back.cp.root == cp.root
  let empty = parseCheckpoint(checkpointText(
    Checkpoint(origin: "origin", size: 0, root: parseHexStr(EmptyRoot))))
  doAssert empty.ok and empty.cp.size == 0,
    "size 0 is one digit, not a leading zero"

  # The same shape parses when every line is well formed, so each refusal
  # below is about the one line it changes.
  doAssert parseCheckpoint("origin\n12\n" & root & "\n").ok
  doAssert not parseCheckpoint(text[0 ..< text.len - 1]).ok,
    "a checkpoint with no trailing newline must be refused"
  doAssert not parseCheckpoint("origin\n012\n" & root & "\n").ok,
    "a size with a leading zero must be refused"
  doAssert not parseCheckpoint("origin\n-1\n" & root & "\n").ok,
    "a size that is not decimal digits must be refused"
  doAssert not parseCheckpoint("origin\n\n" & root & "\n").ok,
    "an empty size must be refused"
  doAssert not parseCheckpoint("origin\n12\n" & b64("too short") & "\n").ok,
    "a root shorter than 32 bytes must be refused"
  doAssert not parseCheckpoint("origin\n12\n" & b64(cp.root & "x") & "\n").ok,
    "a root longer than 32 bytes must be refused"
  doAssert not parseCheckpoint(text & "an extension line\n").ok,
    "an extension line must be refused"
  doAssert not parseCheckpoint("an origin\n12\n" & root & "\n").ok,
    "an origin with a space must be refused"
  echo "PASS: checkpoint text round-trips and malformed text is refused"

block signedNoteRoundTrips:
  let text = "example.invalid/log/0123456789abcdef\n7\n" &
             b64(leafHash("root")) & "\n"
  let sigs = [
    NoteSig(name: "example.invalid/log/0123456789abcdef",
            keyId: "\x01\x02\x03\x04", sig: "first signature bytes"),
    NoteSig(name: "witness.example", keyId: "\xff\x00\x7f\x0a",
            sig: "\x00\x01second\xfe")]
  let note = noteText(text, sigs)
  doAssert note == text & "\n" &
    NoteDash & sigs[0].name & " " & b64(sigs[0].keyId & sigs[0].sig) & "\n" &
    NoteDash & sigs[1].name & " " & b64(sigs[1].keyId & sigs[1].sig) & "\n"
  let back = parseNote(note)
  doAssert back.ok, "a note this module wrote must parse"
  doAssert back.text == text
  doAssert back.sigs.len == 2
  for i in 0 .. 1:
    doAssert back.sigs[i].name == sigs[i].name and
             back.sigs[i].keyId == sigs[i].keyId and
             back.sigs[i].sig == sigs[i].sig, &"signature line {i}"

  # The text runs to the last blank line, so it may hold one itself.
  let spaced = "first\n\nsecond\n"
  let again = parseNote(noteText(spaced, sigs))
  doAssert again.ok and again.text == spaced and again.sigs.len == 2

  # `AQIDBAU=` is the canonical base64 of the bytes 01 02 03 04 05: a key id
  # and a one-byte signature.
  let line = NoteDash & "name.example AQIDBAU=\n"
  let plain = parseNote(text & "\n" & line)
  doAssert plain.ok and plain.sigs.len == 1
  doAssert plain.sigs[0].keyId == "\x01\x02\x03\x04" and plain.sigs[0].sig == "\x05"
  doAssert not parseNote(text & line).ok,
    "a note with no blank line must be refused"
  doAssert not parseNote(text & "\n").ok,
    "a note with no signature line must be refused"
  doAssert not parseNote(text & "\n" & "name.example AQIDBAU=\n").ok,
    "a signature line without the dash prefix must be refused"
  doAssert not parseNote(text & "\n" & line[0 ..< line.len - 1]).ok,
    "a last signature line with no newline must be refused"
  doAssert not parseNote("a\ttab\n" & "\n" & line).ok,
    "a tab in the text must be refused"
  doAssert not parseNote("a\x7fdelete\n" & "\n" & line).ok,
    "a delete character in the text must be refused"
  doAssert not parseNote(text & "\n" & NoteDash & "name.example AQIDBAV=\n").ok,
    "a signature in non-canonical base64 must be refused"
  doAssert not parseNote(text & "\n" & NoteDash & "name.example AQIDBA==\n").ok,
    "a key id with no signature after it must be refused"
  doAssert not parseNote(text & "\n" & NoteDash & "two names AQIDBAU=\n").ok,
    "a signature line with three fields must be refused"
  echo "PASS: signed notes round-trip and malformed notes are refused"

block base64IsCanonicalOnly:
  var raw = ""
  for i in 0 .. 255:
    raw.add(char(i))
  for n in 1 .. 40:
    let got = unb64(b64(raw[0 ..< n]))
    doAssert got.ok and got.raw == raw[0 ..< n], &"{n} bytes"
  let whole = unb64(b64(raw))
  doAssert whole.ok and whole.raw == raw
  doAssert unb64("QQ==").ok and unb64("QQ==").raw == "A"
  doAssert unb64("+/+/").ok
  doAssert not unb64("QR==").ok, "spare bits that are not zero must be refused"
  doAssert not unb64("QQ").ok, "missing padding must be refused"
  doAssert not unb64("").ok, "the empty string must be refused"
  doAssert not unb64("QQ=\n").ok, "a newline must be refused"
  doAssert not unb64("QU J").ok, "a space must be refused"
  doAssert not unb64("-_-_").ok, "the URL alphabet must be refused"
  echo "PASS: unb64 accepts canonical padded base64 only"

block tilePathsFollowTheLayout:
  doAssert pathElements(0) == "000"
  doAssert pathElements(5) == "005"
  doAssert pathElements(255) == "255"
  doAssert pathElements(1000) == "x001/000"
  doAssert pathElements(1234067) == "x001/x234/067"
  doAssert tilePath(0, 0, 256) == "tile/0/000"
  doAssert tilePath(0, 0, 5) == "tile/0/000.p/5"
  doAssert entriesPath(1, 3) == "tile/entries/001.p/3"
  echo "PASS: tile and entry paths follow the tlog-tiles layout"

block bundlesLengthPrefixEachEntry:
  let long = repeat('x', 300)
  let data = encodeBundle(["", "a", long])
  doAssert data == "\x00\x00" & "\x00\x01a" & "\x01\x2c" & long
  doAssert decodeBundle(data) == @["", "a", long]
  echo "PASS: a bundle puts a big-endian uint16 length before each entry"

block tilesForSmallTrees:
  discard tileTable(1, ["tile/entries/000.p/1", "tile/0/000.p/1"])

  let full = tileTable(256, ["tile/entries/000", "tile/0/000", "tile/1/000.p/1"])
  let fullHashes = hashesOf(sampleLeaves(256))
  doAssert full["tile/1/000.p/1"] == naiveRoot(fullHashes, 0, 256)

  let over = tileTable(257, [
    "tile/entries/000", "tile/entries/001.p/1",
    "tile/0/000", "tile/0/001.p/1", "tile/1/000.p/1"])
  let overHashes = hashesOf(sampleLeaves(257))
  doAssert over["tile/1/000.p/1"] == treeRoot(overHashes[0 ..< 256]),
    "the level-1 hash is the root over the first 256 leaf hashes"
  doAssert over["tile/1/000.p/1"] == naiveRoot(overHashes, 0, 256)
  echo "PASS: tileFiles lays out trees of 1, 256 and 257 leaves"

block tilesForATreeOfThreeLevels:
  const n = 65537
  var want: seq[string] = @[]
  for i in 0 .. 255:
    want.add("tile/entries/" & intToStr(i, 3))
    want.add("tile/0/" & intToStr(i, 3))
  want.add(["tile/entries/256.p/1", "tile/0/256.p/1", "tile/1/000",
            "tile/2/000.p/1"])
  let tiles = tileTable(n, want)
  doAssert tiles.len == 516
  let hashes = hashesOf(sampleLeaves(n))
  var level1 = ""
  for i in 0 .. 255:
    level1.add(naiveRoot(hashes, i * 256, (i + 1) * 256))
  doAssert tiles["tile/1/000"] == level1,
    "a full level-1 tile holds the roots of the 256 full level-0 tiles"
  doAssert tiles["tile/2/000.p/1"] == naiveRoot(hashes, 0, 65536)
  doAssert treeRoot(hashes) == nodeHash(tiles["tile/2/000.p/1"], hashes[65536])
  echo "PASS: tileFiles lays out a tree of 65537 leaves"

block leafLinesRoundTrip:
  let hash = repeat("0123456789abcdef", 4)
  let added = LogLeaf(clock: 7, time: 1700000000, put: true, hash: hash,
                      path: "e/0123456789abcdef.gpg")
  let line = leafLine(added)
  doAssert line == "1 7 1700000000 put " & hash & " e/0123456789abcdef.gpg", line
  let back = parseLeaf(line)
  doAssert back.ok
  doAssert back.leaf.clock == 7 and back.leaf.time == 1700000000 and
           back.leaf.put and back.leaf.hash == hash and
           back.leaf.path == added.path

  # The path is the last field, so it keeps its spaces.
  let gone = LogLeaf(clock: 8, time: 1700000001, put: false,
                     path: "a dir/with space.gpg")
  doAssert leafLine(gone) == "1 8 1700000001 del - a dir/with space.gpg"
  let goneBack = parseLeaf(leafLine(gone))
  doAssert goneBack.ok and not goneBack.leaf.put
  doAssert goneBack.leaf.hash == "" and goneBack.leaf.path == gone.path
  doAssert goneBack.leaf.clock == 8

  doAssert not parseLeaf("2 7 1700000000 put " & hash & " x.gpg").ok,
    "a leaf of another version must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash[0 ..< 63] & " x.gpg").ok,
    "a hash of 63 digits must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash.toUpperAscii() & " x.gpg").ok,
    "an upper-case hash must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash[0 ..< 63] & "g x.gpg").ok,
    "a hash with a digit that is not hex must not parse"
  doAssert not parseLeaf("1 7 1700000000 del " & hash & " x.gpg").ok,
    "a removal that carries a hash must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash & " a\tb.gpg").ok,
    "a path with a tab must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash & " a\x7fb.gpg").ok,
    "a path with a delete character must not parse"
  doAssert not parseLeaf("1 0 1700000000 put " & hash & " x.gpg").ok,
    "a clock below one must not parse"
  doAssert not parseLeaf("1 seven 1700000000 put " & hash & " x.gpg").ok,
    "a clock that is not a number must not parse"
  doAssert not parseLeaf("1 7 1700000000 put " & hash).ok,
    "a leaf with no path must not parse"
  echo "PASS: leaf lines round-trip and malformed leaves are refused"

# --- Part 2: the vault log on real vaults ---

proc setupTestGpgHome(): string =
  result = createTempDir("nimvault_log_", "_gpg")
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})
  putEnv("GNUPGHOME", result)
  let keyScript = result / "keygen.txt"
  writeFile(keyScript, """
%no-protection
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: NimVault LogTest
Name-Email: logtest@nimvault.local
Expire-Date: 0
%commit
""")
  let (output, code) = execCmdEx(&"gpg --batch --gen-key {keyScript.quoteShell}")
  doAssert code == 0, &"GPG keygen failed:\n{output}"

proc getTestKeyId(): string =
  let (output, code) = execCmdEx("gpg --list-keys --keyid-format long --with-colons logtest@nimvault.local")
  doAssert code == 0, &"GPG list-keys failed:\n{output}"
  for line in output.splitLines:
    if line.startsWith("pub:"):
      let parts = line.split(':')
      if parts.len > 4:
        return parts[4]
  doAssert false, "Could not find test key ID"

proc pinGitIdentity() =
  ## Throwaway repos commit.
  ## A runner with no user.email refuses the commit.
  ## Signing follows the ambient config and is not what these tests check.
  putEnv("GIT_AUTHOR_NAME", "NimVault Test")
  putEnv("GIT_AUTHOR_EMAIL", "test@nimvault.local")
  putEnv("GIT_COMMITTER_NAME", "NimVault Test")
  putEnv("GIT_COMMITTER_EMAIL", "test@nimvault.local")
  putEnv("GIT_CONFIG_COUNT", "1")
  putEnv("GIT_CONFIG_KEY_0", "commit.gpgsign")
  putEnv("GIT_CONFIG_VALUE_0", "false")

proc gitCommit(repo, msg: string) =
  ## A discarded failure leaves HEAD where it was.
  pinGitIdentity()
  let (output, code) = execCmdEx(
    &"git add -A && git commit -m {msg.quoteShell}", workingDir = repo)
  doAssert code == 0, output

proc setupTestRepo(): string =
  result = createTempDir("nimvault_repo_", "_test")
  pinGitIdentity()
  let (_, code) = execCmdEx("git init", workingDir = result)
  doAssert code == 0
  # Create initial commit so git rev-parse works
  writeFile(result / ".gitkeep", "")
  gitCommit(result, "init")

# Setup
let gpgHome = setupTestGpgHome()
let keyId = getTestKeyId()
# Every log call reads this variable, so it is set before the first vault
# exists. Each vault gets its own directory beneath it.
let stateA = createTempDir("nimvault_log_", "_state")
putEnv("NIMVAULT_STATE_DIR", stateA)

type Vault = tuple[repo: string, cfg: GpgConfig, files: seq[string]]

proc newVault(names: openArray[string]): Vault =
  ## A sealed vault with one tracked file per name, and no log yet.
  result.repo = setupTestRepo()
  result.cfg = GpgConfig(recipient: keyId, root: result.repo)
  createDir(result.repo / "secrets")
  for name in names:
    let path = result.repo / "secrets" / name
    writeFile(path, "value of " & name)
    add(result.repo, path, result.cfg)
    result.files.add(path)
  seal(result.repo, result.cfg)

proc payloadOf(repo: string, cfg: GpgConfig, path: string): string =
  ## The payload of the entry stored for `path`, relative to `.vault/`.
  for e in loadManifest(repo, cfg = cfg):
    if resolvePath(cfg, e.path) == path:
      return e.id & cfg.blobExt
  doAssert false, "no entry for " & path

proc vaultFiles(repo: string): seq[string] =
  ## Every file under `.vault/` but the plaintext config and the log,
  ## relative to `.vault/`.
  let dir = vaultDir(repo)
  for path in walkDirRec(dir):
    let rel = relativePath(path, dir)
    if rel == "config" or rel.startsWith("log/"):
      continue
    result.add(rel)
  result.sort()

proc loggedFiles(repo: string): seq[string] =
  ## The files `log init` signs: all of `vaultFiles` but the blob-index,
  ## which the log replaces.
  for rel in vaultFiles(repo):
    if rel != "blob-index":
      result.add(rel)

proc writerIdsOf(repo: string): seq[string] =
  for kind, path in walkDir(logDir(repo)):
    if kind == pcDir and isWriterId(path.extractFilename):
      result.add(path.extractFilename)
  result.sort()

proc linesOf(path: string): seq[string] =
  let data = readFile(path)
  if data.len == 0:
    return
  doAssert data.endsWith("\n"), path & " does not end in a newline"
  data[0 ..< data.len - 1].split('\n')

proc leavesOnDisk(repo, writer: string): seq[string] =
  ## One writer's leaves as its files hold them: the segments in order, then
  ## the tail.
  let dir = logDir(repo) / writer
  var n = 0
  while fileExists(dir / "seg" / intToStr(n, 6)):
    result.add(linesOf(dir / "seg" / intToStr(n, 6)))
    inc n
  result.add(linesOf(dir / "tail"))

proc checkpointOf(path: string): tuple[cp: Checkpoint, sigs: seq[NoteSig],
                                       text: string] =
  ## The checkpoint, the signature lines and the signed text of the note at
  ## `path`.
  let note = parseNote(readFile(path))
  doAssert note.ok, path & " is not a signed note"
  let parsed = parseCheckpoint(note.text)
  doAssert parsed.ok, path & " holds no checkpoint"
  (parsed.cp, note.sigs, note.text)

proc drift(repo: string, cfg: GpgConfig): LogDrift =
  logDrift(loadVaultLog(repo, cfg), diskState(repo))

proc clean(d: LogDrift): bool =
  ## No file contradicts a leaf and no file lacks one.
  d.contradicts == 0 and d.unlogged.len == 0

proc refusal(action: proc()): tuple[code: int, msg: string] =
  ## The exit code and message of the NimvaultError `action` raises. Code 0
  ## means it raised nothing.
  try:
    action()
  except NimvaultError as err:
    result = (code: err.code, msg: err.msg)

proc named(problems: seq[string], text: string): bool =
  for p in problems:
    if text in p:
      return true

proc logProblems(problems: seq[string]): seq[string] =
  for p in problems:
    if p.startsWith("vault log"):
      result.add(p)

proc otherBase64Char(text: string, at: int): string =
  ## `text` with the base64 character at `at` replaced by a different one.
  result = text
  result[at] = (if text[at] == 'A': 'B' else: 'A')

proc dummyName(i: int): string =
  toHex(i, 16).toLowerAscii() & ".gpg"

proc dummyBody(i: int): string =
  "dummy payload " & $i

proc dummyVault(n: int): string =
  ## A directory whose `.vault/` holds `n` small files named like payloads.
  ## The log hashes files and never opens them, so no key is involved until
  ## the checkpoint is signed.
  result = createTempDir("nimvault_log_", "_dummy")
  createDir(result / ".vault")
  for i in 0 ..< n:
    writeFile(result / ".vault" / dummyName(i), dummyBody(i))

block logInitRecordsEveryFile:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt", "c.txt"])
  doAssert not logEnabled(repo), "a vault has no log until `log init`"
  doAssert fileExists(vaultDir(repo) / "blob-index"),
    "a vault without a log keeps a blob-index"
  doAssert "has no log" in logReport(repo, cfg)

  # The blob-index gets no leaf: the log says what it said, signed.
  let wanted = loggedFiles(repo)
  let n = logInit(repo, cfg)
  doAssert n == wanted.len and n > 0,
    &"log init wrote {n} leaves for {wanted.len} files"
  doAssert not fileExists(vaultDir(repo) / "blob-index"),
    "log init removes the blob-index"
  let onDisk = vaultFiles(repo)
  doAssert onDisk == wanted, "log init removes the blob-index and no other file"
  doAssert logEnabled(repo)
  let ids = writerIdsOf(repo)
  doAssert ids.len == 1, $ids
  doAssert ids[0] == localWriter(repo, create = false)
  doAssert fileExists(logDir(repo) / ids[0] / CheckpointName)
  doAssert fileExists(logDir(repo) / ids[0] / "tail")

  # The writer id and the pinned checkpoint land under NIMVAULT_STATE_DIR.
  var remembered: seq[string] = @[]
  for path in walkDirRec(stateA):
    remembered.add(path.extractFilename)
  doAssert "writer" in remembered and "pins" in remembered, $remembered

  let log = loadVaultLog(repo, cfg)
  doAssert log.enabled
  doAssert log.writers.len == 1 and log.writers[0].writer == ids[0]
  doAssert log.writers[0].leaves.len == n
  doAssert log.writers[0].leaves == leavesOnDisk(repo, ids[0])
  doAssert log.state == diskState(repo), "the log must say what is on disk"
  var logged: seq[string] = @[]
  for path in log.state.keys:
    logged.add(path)
  logged.sort()
  doAssert logged == onDisk, $logged
  for f in files:
    doAssert payloadOf(repo, cfg, f) in log.state
  doAssert clean(logDrift(log, diskState(repo)))

  let (cp, sigs, _) = checkpointOf(logDir(repo) / ids[0] / CheckpointName)
  doAssert cp.origin == originFor(ids[0]) and cp.size == n
  doAssert cp.root == naiveRoot(hashesOf(log.writers[0].leaves), 0, n)
  doAssert sigs.len == 1 and sigs[0].name == cp.origin

  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  let report = logReport(repo, cfg)
  doAssert ids[0] in report and "every file under .vault matches the log" in report,
    report
  echo "PASS: log init signs one leaf per file and drops the blob-index"

  let again = refusal(proc() = discard logInit(repo, cfg))
  doAssert again.code == 1 and "already has a log" in again.msg, again.msg
  doAssert logInit(repo, cfg, reset = true) == n
  doAssert writerIdsOf(repo) == ids, "a checkout keeps its writer id"
  doAssert clean(drift(repo, cfg))
  removeDir(repo)
  echo "PASS: a second log init needs reset"

block failedSignatureLeavesNoLog:
  let (repo, cfg, _) = newVault(["a.txt"])
  let index = vaultDir(repo) / "blob-index"
  let indexBytes = readFile(index)
  let held = vaultFiles(repo)

  # Two signers that cannot sign: an ssh key file that is absent, and a gpg
  # key whose secret part is not in this keyring. The checkpoint is signed
  # before a file is written or removed, so both leave the vault as it was.
  var noSshKey = cfg
  noSshKey.signer = "ssh"
  noSshKey.signKey = repo / "no-such-key"
  var noSecretKey = cfg
  noSecretKey.recipient = "0123456789ABCDEF0123456789ABCDEF01234567"
  for bad in [noSshKey, noSecretKey]:
    var failed: tuple[code: int, msg: string]
    try:
      discard logInit(repo, bad)
    except NimvaultError as err:
      failed = (code: err.code, msg: err.msg)
    doAssert failed.code == 1,
      &"log init with signer `{bad.signer}` and recipient {bad.recipient} " &
      &"gave code {failed.code}: {failed.msg}"
    doAssert not dirExists(logDir(repo)),
      "a failed signature must leave no log directory"
    doAssert fileExists(index) and readFile(index) == indexBytes,
      "a failed signature must leave the blob-index"
    doAssert vaultFiles(repo) == held
    doAssert not loadVaultLog(repo, cfg).enabled,
      "a failed signature must pin nothing"

  let wanted = loggedFiles(repo)
  doAssert logInit(repo, cfg) == wanted.len
  doAssert not fileExists(index)
  doAssert clean(drift(repo, cfg))
  removeDir(repo)
  echo "PASS: log init with a signer that fails leaves no log and keeps the blob-index"

block sealAppendsWhatItChanged:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let other = payloadOf(repo, cfg, files[1])
  let before = loadVaultLog(repo, cfg)
  let oldLeaves = before.writers[0].leaves
  let oldHash = before.state[rel]

  writeFile(files[0], "an edited value")
  seal(repo, cfg)
  let after = loadVaultLog(repo, cfg)
  doAssert after.writers.len == 1
  let leaves = after.writers[0].leaves
  doAssert leaves.len > oldLeaves.len, "a seal that changed a file appends leaves"
  doAssert leaves[0 ..< oldLeaves.len] == oldLeaves, "the log only grows"
  doAssert after.state[rel] == sha256sum(vaultDir(repo) / rel),
    "the payload maps to the hash of the bytes the seal wrote"
  doAssert after.state[rel] != oldHash
  doAssert after.state[other] == before.state[other]
  doAssert after.clock == before.clock + 1
  var touched: seq[string] = @[]
  for line in leaves[oldLeaves.len .. ^1]:
    let p = parseLeaf(line)
    doAssert p.ok and p.leaf.put and p.leaf.clock == after.clock, line
    touched.add(p.leaf.path)
  doAssert sorted(touched) == sorted(@[rel, "e/" & rel]),
    "one leaf per file the seal wrote: " & $touched
  doAssert clean(logDrift(after, diskState(repo)))
  doAssert not fileExists(vaultDir(repo) / "blob-index"),
    "a vault with a log writes no blob-index"

  let dir = logDir(repo) / after.writers[0].writer
  let cpBytes = readFile(dir / CheckpointName)
  let tailBytes = readFile(dir / "tail")
  seal(repo, cfg)
  doAssert readFile(dir / CheckpointName) == cpBytes,
    "a seal that changed nothing must not sign a checkpoint"
  doAssert readFile(dir / "tail") == tailBytes,
    "a seal that changed nothing must not append a leaf"
  doAssert checkVault(repo, cfg).problems.len == 0
  removeDir(repo)
  echo "PASS: seal appends a leaf per changed file and nothing when idle"

block addAndRemoveKeepTheLogInStep:
  let (repo, cfg, _) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let extra = repo / "secrets" / "extra.txt"
  writeFile(extra, "an extra secret")
  add(repo, extra, cfg)
  let rel = payloadOf(repo, cfg, extra)
  var log = loadVaultLog(repo, cfg)
  doAssert rel in log.state and ("e/" & rel) in log.state
  doAssert rel notin log.removed
  doAssert log.state[rel] == sha256sum(vaultDir(repo) / rel)
  doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))

  remove(repo, extra, cfg)
  log = loadVaultLog(repo, cfg)
  doAssert rel notin log.state, "a removed payload leaves the state"
  doAssert ("e/" & rel) notin log.state, "a removed record leaves the state"
  doAssert rel in log.removed and ("e/" & rel) in log.removed,
    "the latest leaf of a removed file is a `del`"
  doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  removeDir(repo)
  echo "PASS: add and remove leave no drift"

block removedEntryPutBackIsRefused:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[1])
  let vdir = vaultDir(repo)
  # A copy of the vault from before the entry goes.
  let aside = createTempDir("nimvault_log_", "_aside")
  copyDirWithPermissions(vdir, aside / "vault")
  let held = vaultFiles(repo)

  remove(repo, files[1], cfg)
  var back: seq[string] = @[]
  for name in held:
    if not fileExists(vdir / name):
      back.add(name)
  doAssert rel in back and ("e/" & rel) in back,
    "remove deletes the payload and its record: " & $back
  var log = loadVaultLog(repo, cfg)
  for name in back:
    doAssert name in log.removed and name notin log.state, name
  doAssert clean(logDrift(log, diskState(repo)))

  # The payload and its record verify on their own: this key signed both.
  # The `del` leaves are what says the entry is gone.
  for name in back:
    createDir(parentDir(vdir / name))
    copyFileWithPermissions(aside / "vault" / name, vdir / name)
  let d = drift(repo, cfg)
  doAssert d.revived == back, $d
  doAssert d.contradicts == back.len and d.unlogged.len == 0, $d

  let viaGet = refusal(proc() = discard get(repo, files[1], cfg))
  doAssert viaGet.code == 2 and ("removed and back " & rel) in viaGet.msg,
    "get: " & viaGet.msg
  let viaUnseal = refusal(proc() = unseal(repo, cfg))
  doAssert viaUnseal.code == 2 and ("removed and back " & rel) in viaUnseal.msg,
    "unseal: " & viaUnseal.msg
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 2 and ("removed and back " & rel) in viaSeal.msg,
    "seal: " & viaSeal.msg
  doAssert drift(repo, cfg).revived == back,
    "a refused command must not sign a file that is back"
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: " & rel & " was removed and is back"),
    $ck.problems
  doAssert ("removed and back " & rel) in logReport(repo, cfg)
  echo "PASS: a removed entry put back stops get, unseal and seal"

  doAssert logAccept(repo, cfg) == back.len
  log = loadVaultLog(repo, cfg)
  for name in back:
    doAssert name in log.state and name notin log.removed, name
  doAssert clean(logDrift(log, diskState(repo)))
  doAssert logProblems(checkVault(repo, cfg).problems).len == 0
  doAssert get(repo, files[1], cfg) == "value of b.txt"
  removeDir(aside)
  removeDir(repo)
  echo "PASS: log accept signs a restored entry"

block rollbackOfOneEntryIsRefused:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let other = payloadOf(repo, cfg, files[1])
  let blob = vaultDir(repo) / rel
  let older = readFile(blob)
  writeFile(files[0], "the newer value")
  seal(repo, cfg)
  let newer = readFile(blob)
  doAssert newer != older
  doAssert get(repo, files[0], cfg) == "the newer value"

  # The older payload is a file this key signed once. The log is what says it
  # is not the latest.
  writeFile(blob, older)
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 2 and rel in viaGet.msg, "get: " & viaGet.msg
  let viaUnseal = refusal(proc() = unseal(repo, cfg))
  doAssert viaUnseal.code == 2 and rel in viaUnseal.msg, "unseal: " & viaUnseal.msg
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 2 and rel in viaSeal.msg, "seal: " & viaSeal.msg
  doAssert drift(repo, cfg).changed == @[rel],
    "a refused seal must not sign the file it refused"
  # status reads without the guard and writes nothing of its own.
  discard statusReport(repo, cfg)
  doAssert drift(repo, cfg).changed == @[rel],
    "status must not sign a file it did not change"
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: changed " & rel), $ck.problems
  echo "PASS: a payload put back to an older copy stops get, unseal and seal"

  doAssert logAccept(repo, cfg) == 1
  doAssert clean(drift(repo, cfg))
  doAssert logProblems(checkVault(repo, cfg).problems).len == 0

  # A named path has to differ from the log. One that matches it, or that
  # names no file, is an error and signs nothing.
  writeFile(blob, newer)
  doAssert drift(repo, cfg).changed == @[rel]
  let same = refusal(proc() = discard logAccept(repo, cfg, only = @[other]))
  doAssert same.code == 1 and "does not differ" in same.msg, same.msg
  let absent = refusal(proc() = discard logAccept(repo, cfg,
                                                  only = @["no/such/path"]))
  doAssert absent.code == 1 and "no/such/path" in absent.msg, absent.msg
  let mixed = refusal(proc() = discard logAccept(repo, cfg,
                                                 only = @[rel, "no/such/path"]))
  doAssert mixed.code == 1, mixed.msg
  doAssert drift(repo, cfg).changed == @[rel],
    "a refused accept must sign nothing"
  doAssert logAccept(repo, cfg, only = @[rel]) == 1
  doAssert clean(drift(repo, cfg))
  let after = checkVault(repo, cfg)
  doAssert after.problems.len == 0, $after.problems
  doAssert get(repo, files[0], cfg) == "the newer value"
  removeDir(repo)
  echo "PASS: log accept signs the files as they are, and only when asked"

block deletedFileIsMissing:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let blob = vaultDir(repo) / rel
  # The payload moves out of the vault and back, so it returns as the same
  # file with the same mode.
  let held = repo / "held-payload"
  moveFile(blob, held)
  let d = drift(repo, cfg)
  doAssert d.missing == @[rel] and d.contradicts == 1, $d
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: missing " & rel), $ck.problems
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 2 and ("missing " & rel) in viaGet.msg, viaGet.msg
  doAssert drift(repo, cfg).missing == @[rel],
    "a refused read must not sign the removal"
  moveFile(held, blob)
  doAssert clean(drift(repo, cfg))
  doAssert get(repo, files[0], cfg) == "value of a.txt"
  removeDir(repo)
  echo "PASS: a deleted file is reported as missing"

block strayFileIsNotInTheLog:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let stray = "0123456789abcdef" & cfg.blobExt
  copyFile(vaultDir(repo) / rel, vaultDir(repo) / stray)
  doAssert drift(repo, cfg).unlogged == @[stray]
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: " & stray & " is not in the log"),
    $ck.problems

  # No command trusts a file the log has never seen, so one alone stops none.
  discard beginLog(repo, cfg)
  doAssert get(repo, files[0], cfg) == "value of a.txt"

  # A write signs what it changed and leaves the stray file unsigned.
  writeFile(files[1], "b edited beside a stray file")
  seal(repo, cfg)
  let d = drift(repo, cfg)
  doAssert d.unlogged == @[stray] and d.contradicts == 0, $d

  doAssert logAccept(repo, cfg) == 1
  doAssert clean(drift(repo, cfg))
  removeDir(repo)
  echo "PASS: a stray file is reported, blocks no read and is not signed by a seal"

block wholeLogRollbackIsRefused:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let aside = createTempDir("nimvault_log_", "_aside")
  copyDir(logDir(repo), aside / "log")
  writeFile(files[0], "written after the copy")
  seal(repo, cfg)
  doAssert clean(drift(repo, cfg))

  # The older log is whole and validly signed. Only what this checkout
  # remembers says that it is short.
  removeDir(logDir(repo))
  copyDir(aside / "log", logDir(repo))
  let back = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert back.code == 2 and "went back" in back.msg, back.msg
  let viaGet = refusal(proc() = discard get(repo, files[0], cfg))
  doAssert viaGet.code == 2, viaGet.msg
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "went back"), $ck.problems

  logRepin(repo, cfg)
  let log = loadVaultLog(repo, cfg)
  doAssert log.enabled
  let d = logDrift(log, diskState(repo))
  doAssert rel in d.changed, $d
  discard logAccept(repo, cfg)
  doAssert clean(drift(repo, cfg))
  removeDir(aside)
  removeDir(repo)
  echo "PASS: a log put back to an older copy is refused until repin"

block removedLogIsRefused:
  let (repo, cfg, _) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let w = localWriter(repo, create = false)
  let aside = createTempDir("nimvault_log_", "_aside")

  copyDir(logDir(repo) / w, aside / w)
  removeDir(logDir(repo) / w)
  let lost = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert lost.code == 2 and "is gone" in lost.msg, lost.msg
  copyDir(aside / w, logDir(repo) / w)
  doAssert loadVaultLog(repo, cfg).enabled

  removeDir(logDir(repo))
  let gone = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert gone.code == 2, gone.msg
  let viaSeal = refusal(proc() = seal(repo, cfg))
  doAssert viaSeal.code == 2, viaSeal.msg
  forgetPins(repo)
  doAssert not loadVaultLog(repo, cfg).enabled
  removeDir(aside)
  removeDir(repo)
  echo "PASS: a removed log is refused while this checkout remembers it"

block corruptedLogFilesAreRefused:
  let (repo, cfg, _) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let w = localWriter(repo, create = false)

  let tailPath = logDir(repo) / w / "tail"
  let goodTail = readFile(tailPath)
  var badTail = goodTail
  let mid = goodTail.len div 2
  badTail[mid] = char(ord(badTail[mid]) xor 1)
  writeFile(tailPath, badTail)
  let viaTail = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert viaTail.code == 2, "a flipped byte in the tail: " & viaTail.msg
  writeFile(tailPath, goodTail)
  doAssert loadVaultLog(repo, cfg).enabled
  echo "PASS: a flipped byte in a leaf is refused"

  # The four bytes of the key id open the signature and are not signed, so
  # the edit goes near the end of the line. A checkpoint equal to the pinned
  # one is not verified again, so the pins go first.
  let cpPath = logDir(repo) / w / CheckpointName
  let goodNote = readFile(cpPath)
  let at = goodNote.len - 12
  doAssert at > goodNote.rfind(' ') + 8, "the signature line is too short to edit"
  writeFile(cpPath, otherBase64Char(goodNote, at))
  forgetPins(repo)
  let viaSig = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert viaSig.code == 2 and "signature verification failed" in viaSig.msg,
    viaSig.msg
  writeFile(cpPath, goodNote)
  doAssert loadVaultLog(repo, cfg).enabled
  removeDir(repo)
  echo "PASS: a flipped byte in the checkpoint signature is refused"

block twoWritersKeepSeparateLogs:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let first = localWriter(repo, create = false)
  let relA = payloadOf(repo, cfg, files[0])
  let relB = payloadOf(repo, cfg, files[1])
  let firstCp = readFile(logDir(repo) / first / CheckpointName)
  let firstTail = readFile(logDir(repo) / first / "tail")
  var firstClock = 0
  for line in leavesOnDisk(repo, first):
    let p = parseLeaf(line)
    doAssert p.ok, line
    firstClock = max(firstClock, p.leaf.clock)

  # A second state directory is a second checkout: it has no writer id and
  # has verified nothing yet.
  let stateB = createTempDir("nimvault_log_", "_state")
  try:
    putEnv("NIMVAULT_STATE_DIR", stateB)
    doAssert localWriter(repo, create = false) == ""
    writeFile(files[0], "written by the second checkout")
    seal(repo, cfg)
    let second = localWriter(repo, create = false)
    doAssert isWriterId(second) and second != first
    doAssert writerIdsOf(repo) == sorted(@[first, second]), $writerIdsOf(repo)
    doAssert readFile(logDir(repo) / first / CheckpointName) == firstCp,
      "a writer must not touch another writer's checkpoint"
    doAssert readFile(logDir(repo) / first / "tail") == firstTail,
      "a writer must not touch another writer's leaves"
    let secondLeaves = leavesOnDisk(repo, second)
    doAssert secondLeaves.len > 0
    for line in secondLeaves:
      let p = parseLeaf(line)
      doAssert p.ok and p.leaf.clock > firstClock,
        "a write stamps its leaves above every clock it can see: " & line
    var log = loadVaultLog(repo, cfg)
    doAssert log.writers.len == 2
    doAssert log.state[relA] == sha256sum(vaultDir(repo) / relA),
      "the leaf with the higher clock decides"
    doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))

    # The first checkout meets the second writer's log and takes it on first
    # use.
    putEnv("NIMVAULT_STATE_DIR", stateA)
    doAssert localWriter(repo, create = false) == first
    log = loadVaultLog(repo, cfg)
    doAssert log.writers.len == 2
    doAssert log.state[relA] == sha256sum(vaultDir(repo) / relA)
    doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))

    # It writes again, and the second checkout accepts the longer first log
    # because it starts with the leaves that checkout verified.
    let secondCp = readFile(logDir(repo) / second / CheckpointName)
    writeFile(files[1], "written by the first checkout again")
    seal(repo, cfg)
    doAssert readFile(logDir(repo) / first / CheckpointName) != firstCp
    doAssert readFile(logDir(repo) / second / CheckpointName) == secondCp
    putEnv("NIMVAULT_STATE_DIR", stateB)
    log = loadVaultLog(repo, cfg)
    doAssert log.state[relB] == sha256sum(vaultDir(repo) / relB)
    doAssert log.state[relA] == sha256sum(vaultDir(repo) / relA)
    doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))
  finally:
    putEnv("NIMVAULT_STATE_DIR", stateA)
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  removeDir(stateB)
  removeDir(repo)
  echo "PASS: two checkouts append to separate logs and agree on the state"

block logSpeaksForCiphertextOnly:
  let dir = dummyVault(3)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  let vdir = dir / ".vault"
  writeFile(vdir / "config", "recipient = " & keyId & "\n")
  writeFile(vdir / "blob-index", "# nimvault-blob-index-v1\n")
  # The files a write in progress owns.
  let unfinished = ["0000000000000009.gpg.tmp", "0000000000000009.gpg.tmp.sig",
                    "0000000000000009.gpg.pending"]
  for name in unfinished:
    writeFile(vdir / name, "a write in progress")

  doAssert initLog(dir, cfg) == 3,
    "log init signs the three payloads and nothing else"
  doAssert not fileExists(vdir / "blob-index")
  doAssert fileExists(vdir / "config")
  let disk = diskState(dir)
  var seen: seq[string] = @[]
  for path in disk.keys:
    seen.add(path)
  seen.sort()
  doAssert seen == @[dummyName(0), dummyName(1), dummyName(2)], $seen
  let log = loadVaultLog(dir, cfg)
  doAssert log.state == disk
  doAssert clean(logDrift(log, disk))
  doAssert acceptLog(dir, cfg) == 0, "nothing differs, so nothing is signed"
  for name in unfinished:
    doAssert fileExists(vdir / name), name
  removeDir(dir)
  echo "PASS: the log leaves out the config, the blob-index and unfinished writes"

block initKeepsPinsWhileCiphertextRemains:
  let dir = dummyVault(3)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  doAssert initLog(dir, cfg) == 3

  # Files and no log is what a stripped log looks like, so `init` on such a
  # vault keeps what this checkout remembers.
  removeDir(logDir(dir))
  initVault(dir, keyId)
  let stripped = refusal(proc() = discard loadVaultLog(dir, cfg))
  doAssert stripped.code == 2, stripped.msg

  # An empty vault at the same path starts without the old checkpoints.
  removeDir(dir / ".vault")
  initVault(dir, keyId)
  doAssert not loadVaultLog(dir, cfg).enabled
  removeDir(dir)
  echo "PASS: init forgets the pinned checkpoints of an empty vault only"

block segmentsHoldFullRuns:
  let dir = dummyVault(300)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  doAssert initLog(dir, cfg) == 300
  let w = localWriter(dir, create = false)
  let seg0 = logDir(dir) / w / "seg" / "000000"
  let seg1 = logDir(dir) / w / "seg" / "000001"
  let tailPath = logDir(dir) / w / "tail"
  doAssert fileExists(seg0), "256 leaves fill a segment"
  doAssert linesOf(seg0).len == 256
  doAssert not fileExists(seg1)
  doAssert linesOf(tailPath).len == 44

  var lines = leavesOnDisk(dir, w)
  doAssert lines.len == 300
  for i, line in lines:
    let p = parseLeaf(line)
    doAssert p.ok and p.leaf.put and p.leaf.clock == 1, line
    doAssert p.leaf.path == dummyName(i), line
    doAssert p.leaf.hash == sha256sumBytes(dummyBody(i)), line

  # Forgetting the pins makes the load check the signature as well as the
  # root.
  forgetPins(dir)
  var log = loadVaultLog(dir, cfg)
  doAssert log.writers.len == 1 and log.writers[0].leaves == lines
  doAssert log.writers[0].root == naiveRoot(hashesOf(lines), 0, 300)
  doAssert log.state.len == 300
  doAssert clean(logDrift(log, diskState(dir)))

  # An append that stays in the tail leaves the full segment as it is.
  let seg0Bytes = readFile(seg0)
  writeFile(dir / ".vault" / dummyName(300), dummyBody(300))
  doAssert acceptLog(dir, cfg) == 1
  doAssert readFile(seg0) == seg0Bytes, "a full segment is never written again"
  doAssert linesOf(tailPath).len == 45
  doAssert clean(drift(dir, cfg))

  # 300 more leaves fill a second segment out of the tail.
  for i in 301 .. 600:
    writeFile(dir / ".vault" / dummyName(i), dummyBody(i))
  doAssert acceptLog(dir, cfg) == 300
  doAssert readFile(seg0) == seg0Bytes
  doAssert linesOf(seg1).len == 256
  doAssert linesOf(tailPath).len == 601 - 512
  lines = leavesOnDisk(dir, w)
  doAssert lines.len == 601
  for i, line in lines:
    let p = parseLeaf(line)
    doAssert p.ok and p.leaf.path == dummyName(i), line
  forgetPins(dir)
  log = loadVaultLog(dir, cfg)
  doAssert log.writers[0].leaves == lines and log.clock == 3
  doAssert log.writers[0].root == naiveRoot(hashesOf(lines), 0, 601)
  doAssert clean(logDrift(log, diskState(dir)))
  removeDir(dir)
  echo "PASS: a log past 256 leaves fills segments and still verifies"

block exportWritesATilesTree:
  let dir = dummyVault(300)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  doAssert initLog(dir, cfg) == 300
  let w = localWriter(dir, create = false)
  let dest = createTempDir("nimvault_log_", "_tiles")
  let written = logExport(dir, cfg, dest)
  doAssert written == @[dest / w], $written

  var got: seq[string] = @[]
  for path in walkDirRec(dest / w):
    got.add(relativePath(path, dest / w))
  got.sort()
  doAssert got == sorted(@[
    "checkpoint", "tile/entries/000", "tile/entries/001.p/44",
    "tile/0/000", "tile/0/001.p/44", "tile/1/000.p/1"]), $got

  let lines = leavesOnDisk(dir, w)
  let hashes = hashesOf(lines)
  doAssert readFile(dest / w / "checkpoint") ==
           readFile(logDir(dir) / w / CheckpointName)
  let (cp, sigs, _) = checkpointOf(dest / w / "checkpoint")
  doAssert cp.origin == originFor(w), cp.origin
  doAssert cp.size == 300
  doAssert cp.root == treeRoot(hashes), "the exported root is the root over the leaves"
  doAssert cp.root == naiveRoot(hashes, 0, 300)
  doAssert sigs.len == 1 and sigs[0].name == cp.origin

  # What a tlog-tiles reader needs: the leaf hashes, the hash above each full
  # tile, and the leaves themselves.
  doAssert readFile(dest / w / "tile/0/000") == joined(hashes[0 ..< 256])
  doAssert readFile(dest / w / "tile/0/001.p/44") == joined(hashes[256 ..< 300])
  doAssert readFile(dest / w / "tile/1/000.p/1") == naiveRoot(hashes, 0, 256)
  doAssert decodeBundle(readFile(dest / w / "tile/entries/000")) == lines[0 ..< 256]
  doAssert decodeBundle(readFile(dest / w / "tile/entries/001.p/44")) ==
           lines[256 ..< 300]

  let onlyMine = createTempDir("nimvault_log_", "_tiles")
  doAssert logExport(dir, cfg, onlyMine, writer = w) == @[onlyMine / w]
  let nobody = refusal(proc() = discard logExport(dir, cfg, onlyMine,
                                                  writer = "0000000000000000"))
  doAssert nobody.code == 1 and "no vault log is named" in nobody.msg, nobody.msg
  removeDir(onlyMine)
  removeDir(dest)
  removeDir(dir)
  echo "PASS: log export writes the checkpoint, the tiles and the entry bundles"

block signerNoneSignsWithADigest:
  let (repo, gpgCfg, files) = newVault(["a.txt"])
  # The vault moves to `signer = none`, and the seal writes its records
  # again without a signature.
  var cfg = gpgCfg
  cfg.signer = "none"
  seal(repo, cfg)
  let wanted = loggedFiles(repo)
  doAssert logInit(repo, cfg) == wanted.len
  writeFile(files[0], "edited under signer none")
  seal(repo, cfg)
  let w = localWriter(repo, create = false)
  let cpPath = logDir(repo) / w / CheckpointName
  let (cp, sigs, text) = checkpointOf(cpPath)
  doAssert sigs.len == 1, "a checkpoint carries one signature line"
  doAssert sigs[0].name == originFor(w)
  doAssert sigs[0].sig == sha256Raw(text),
    "with signer none the line carries the SHA-256 of the text"

  forgetPins(repo)
  let log = loadVaultLog(repo, cfg)
  doAssert log.writers.len == 1 and log.writers[0].leaves.len == cp.size
  doAssert clean(logDrift(log, diskState(repo))), $logDrift(log, diskState(repo))
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems

  let good = readFile(cpPath)
  writeFile(cpPath, otherBase64Char(good, good.len - 12))
  forgetPins(repo)
  let viaDigest = refusal(proc() = discard loadVaultLog(repo, cfg))
  doAssert viaDigest.code == 2, viaDigest.msg
  writeFile(cpPath, good)
  doAssert loadVaultLog(repo, cfg).enabled
  removeDir(repo)
  echo "PASS: a signer none vault logs, seals and verifies with a digest line"

block keylessCheckAnchorsOnTheLog:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  var pub = cfg
  pub.publicOnly = true
  var ck = checkVault(repo, pub)
  doAssert ck.keyless
  doAssert ck.anchor == "log", ck.anchor
  doAssert ck.problems.len == 0, $ck.problems

  let rel = payloadOf(repo, cfg, files[0])
  let blob = vaultDir(repo) / rel
  let good = readFile(blob)
  writeFile(blob, good & "x")
  ck = checkVault(repo, pub)
  doAssert ck.anchor == "log", ck.anchor
  doAssert named(ck.problems, "vault log: changed " & rel), $ck.problems
  writeFile(blob, good)
  ck = checkVault(repo, pub)
  doAssert ck.problems.len == 0, $ck.problems
  removeDir(repo)
  echo "PASS: check without a key compares against the signed log"

proc have(bin: string): bool = findExe(bin).len > 0

block ageVaultWithAnSshSigner:
  let keygenBin = if have("age-keygen"): "age-keygen" else: "rage-keygen"
  if not (have("age") or have("rage")) or not have("ssh-keygen") or
     not have(keygenBin):
    echo "SKIP: vault log on an age vault (age, age-keygen or ssh-keygen not installed)"
    break ageVaultWithAnSshSigner

  let work = createTempDir("nimvault_log_", "_age")
  discard execCmdEx(&"git init -q {work.quoteShell}")
  createDir(work / ".vault")

  # age identity and its recipient
  let identPath = work / "id.txt"
  let (kgOut, kgCode) = execCmdEx(&"{keygenBin} -o {identPath.quoteShell}")
  doAssert kgCode == 0, &"age-keygen failed:\n{kgOut}"
  var recipient = ""
  for line in readFile(identPath).splitLines:
    if line.startsWith("# public key: "):
      recipient = line.split(": ")[1].strip()
  doAssert recipient.startsWith("age1"), &"no recipient parsed from {identPath}"

  # ssh key that signs the records and the checkpoint
  let signKey = work / "signkey"
  let (skOut, skCode) = execCmdEx(
    &"ssh-keygen -q -t ed25519 -N '' -f {signKey.quoteShell} -C nimvault-log-test")
  doAssert skCode == 0, &"ssh-keygen failed:\n{skOut}"
  let allowed = work / "allowed_signers"
  writeFile(allowed, "nimvault-log-test " & readFile(signKey & ".pub").strip() & "\n")

  writeFile(work / ".vault" / "config", &"""
recipient = {recipient}
root = repo
backend = age
identity = {identPath}
signer = ssh
sign_key = {signKey}
allowed_signers = {allowed}
signer_identity = nimvault-log-test
""")

  let cfg = initGpgConfig("", work)
  doAssert cfg.usesAge and cfg.signer == "ssh"
  createDir(work / "secrets")
  let secret = work / "secrets" / "tok.txt"
  writeFile(secret, "age-vault-log")
  add(work, secret, cfg)
  seal(work, cfg)

  let wanted = loggedFiles(work)
  doAssert logInit(work, cfg) == wanted.len
  let rel = payloadOf(work, cfg, secret)
  writeFile(secret, "age-vault-log-edited")
  seal(work, cfg)

  # Without pins the load verifies the ssh signature of the checkpoint.
  forgetPins(work)
  let log = loadVaultLog(work, cfg)
  doAssert log.enabled and log.writers.len == 1
  doAssert log.state[rel] == sha256sum(vaultDir(work) / rel)
  doAssert clean(logDrift(log, diskState(work))), $logDrift(log, diskState(work))
  let w = localWriter(work, create = false)
  let (cp, sigs, _) = checkpointOf(logDir(work) / w / CheckpointName)
  doAssert cp.size == log.writers[0].leaves.len
  doAssert sigs.len == 1 and "SSH SIGNATURE" in sigs[0].sig,
    "the signature line carries the ssh signature"
  let ck = checkVault(work, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  doAssert get(work, secret, cfg).strip() == "age-vault-log-edited"
  removeDir(work)
  echo "PASS: an age vault signs its log checkpoint with the ssh signer"

# Cleanup
removeDir(stateA)
removeDir(gpgHome)
delEnv("NIMVAULT_STATE_DIR")
delEnv("GNUPGHOME")
echo "All vault log tests passed."
