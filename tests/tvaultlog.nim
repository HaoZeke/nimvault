## Tests for the vault log.
##
## Part 1 needs no key. It checks `tlog`: RFC 9162 hashing against the
## published RFC 6962 roots, the checkpoint and signed-note text, and the
## tlog-tiles layout. It also checks the two parts of `vaultlog` that are
## plain functions: the leaf line, and which files may lack a leaf.
##
## Part 2 drives `vaultlog` through the commands on throwaway vaults, with a
## throwaway GPG home. What a checkout remembers of the logs (its writer id,
## the checkpoints it verified and the highest clock it has seen) goes to temp
## directories named by NIMVAULT_STATE_DIR, so a second directory stands in
## for a second checkout.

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

proc noteWith(text, name: string): string =
  ## A note over `text` with one signature line under `name`. `AQIDBAU=` is a
  ## key id and a one-byte signature.
  text & "\n" & NoteDash & name & " AQIDBAU=\n"

block notesAndNamesRefuseForbiddenCharacters:
  # A letter outside ASCII is fine in a text and in a name, and a space of any
  # script is fine in a text. Each refusal below is therefore about the
  # characters it adds.
  doAssert validName("example.invalid/log/0123456789abcdef")
  doAssert validName("caf\u00E9.example")
  let plain = parseNote(noteWith("caf\u00E9\u00A0\u3000\n", "caf\u00E9.example"))
  doAssert plain.ok, "a note with letters and spaces outside ASCII must parse"
  doAssert plain.text == "caf\u00E9\u00A0\u3000\n", plain.text
  doAssert plain.sigs.len == 1 and plain.sigs[0].name == "caf\u00E9.example"

  # First bytes that are not UTF-8: one that no sequence holds, a continuation
  # byte alone, two sequences cut short and an overlong form. Then control
  # characters: C0, DEL and C1.
  for bad in ["\xff", "\x80", "\xC3", "\xE2\x80", "\xC0\x80",
              "\x00", "\x1f", "\t", "\r", "\x7f",
              "\u0080", "\u0085", "\u009F"]:
    let shown = "the bytes " & toHexLower(bad)
    doAssert not parseNote(noteWith("a" & bad & "b\n", "name.example")).ok,
      shown & " in the text of a note must be refused"
    doAssert not validName("a" & bad & "b"),
      shown & " in a name must be refused"
    doAssert not parseNote(noteWith("text\n", "a" & bad & "b")).ok,
      shown & " in the name of a signature line must be refused"

  # A name takes no plus and no space of any script either.
  for bad in [" ", "+", "\u00A0", "\u1680", "\u2003", "\u2028", "\u3000"]:
    let shown = "the bytes " & toHexLower(bad)
    doAssert not validName("a" & bad & "b"),
      shown & " in a name must be refused"
    doAssert not parseNote(noteWith("text\n", "a" & bad & "b")).ok,
      shown & " in the name of a signature line must be refused"
  doAssert not validName(""), "an empty name must be refused"
  echo "PASS: notes and names refuse bad UTF-8, control characters and spaces in a name"

block notesCarryAtMostSixtyFourSignatures:
  doAssert MaxNoteSigs == 64, $MaxNoteSigs
  var sigs: seq[NoteSig] = @[]
  for i in 1 .. 64:
    sigs.add(NoteSig(name: "signer" & $i & ".example",
                     keyId: "\x01\x02\x03\x04", sig: "signature " & $i))
  let full = parseNote(noteText("text\n", sigs))
  doAssert full.ok, "64 signature lines must be accepted"
  doAssert full.sigs.len == 64 and full.sigs[63].name == "signer64.example",
    $full.sigs.len
  sigs.add(NoteSig(name: "signer65.example", keyId: "\x01\x02\x03\x04",
                   sig: "signature 65"))
  doAssert not parseNote(noteText("text\n", sigs)).ok,
    "65 signature lines must be refused"
  echo "PASS: a note carries 64 signature lines and not 65"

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

  # The clock has a limit, 2^53. A leaf past it says nothing, so no leaf can
  # push the clock to where the next write would overflow.
  doAssert MaxClock == 9007199254740992, $MaxClock
  let atLimit = parseLeaf("1 " & $MaxClock & " 1700000000 put " & hash & " x.gpg")
  doAssert atLimit.ok and atLimit.leaf.clock == int(MaxClock),
    "a clock at the limit must parse"
  doAssert parseLeaf("1 " & $MaxClock & " 1700000000 del - x.gpg").ok,
    "a removal with a clock at the limit must parse"
  for clock in [$(MaxClock + 1), $high(int), "9223372036854775808"]:
    doAssert not parseLeaf("1 " & clock & " 1700000000 put " & hash & " x.gpg").ok,
      "a put with the clock " & clock & " must not parse"
    doAssert not parseLeaf("1 " & clock & " 1700000000 del - x.gpg").ok,
      "a removal with the clock " & clock & " must not parse"
  echo "PASS: leaf lines round-trip and malformed leaves are refused"

block onlyAFragmentAndItsPayloadMayLackALeaf:
  # A log with no leaf, and files that differ in their names alone. The first
  # list is what passes for the work of a writer with no secret key: anything
  # directly under `a/`, and the payloads whose id a fragment there carries,
  # whichever backend wrote either.
  let publicPaths = @[
    "a/1111111111111111.gpg", "1111111111111111.gpg", "1111111111111111.age",
    "a/2222222222222222.age", "2222222222222222.gpg", "a/notes.txt"]
  # Nobody vouches for these: a payload with no fragment, a record under `e/`
  # without a fragment of its id and one with it, a file below a directory in
  # `a/` and the payload of its id, a text file and a signature file beside a
  # payload, the manifest, a key file, and a payload name in another directory.
  let strayPaths = @[
    "3333333333333333.gpg", "e/3333333333333333.gpg", "e/1111111111111111.gpg",
    "a/sub/4444444444444444.gpg", "4444444444444444.gpg",
    "1111111111111111.txt", "1111111111111111.gpg.sig", "manifest.gpg",
    "keys.0123456789abcdef.gpg", "sub/1111111111111111.gpg"]
  var disk = initTable[string, string]()
  for path in publicPaths & strayPaths:
    disk[path] = repeat("0", 64)
  let d = logDrift(VaultLog(enabled: true), disk)
  doAssert d.unlogged == sorted(publicPaths), $d.unlogged
  doAssert d.stray == sorted(strayPaths), $d.stray
  doAssert d.changed.len + d.missing.len + d.revived.len == 0, $d
  doAssert d.contradicts == strayPaths.len,
    "a stray file stops a command and an unlogged one does not: " & $d.contradicts

  # A payload is let through for its fragment alone. Without the fragment both
  # payloads of that id are files nobody vouches for.
  disk.del("a/1111111111111111.gpg")
  let bare = logDrift(VaultLog(enabled: true), disk)
  doAssert "1111111111111111.gpg" in bare.stray and
           "1111111111111111.age" in bare.stray, $bare
  doAssert bare.unlogged == sorted(@["a/2222222222222222.age",
    "2222222222222222.gpg", "a/notes.txt"]), $bare.unlogged
  doAssert bare.contradicts == strayPaths.len + 2, $bare
  echo "PASS: only an a/ fragment and the payload of its id may lack a leaf"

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

proc stopped(what, text: string, action: proc()) =
  ## `action`, called `what` in the message, is refused with exit code 2 and
  ## a message that holds `text`.
  let got = refusal(action)
  doAssert got.code == 2 and text in got.msg,
    what & " gave code " & $got.code & ": " & got.msg

proc oneLine(text: string): string =
  ## `text` with every run of white space as one space, so a check on a
  ## sentence does not depend on where the message breaks its lines.
  text.splitWhitespace().join(" ")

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

proc loadWithNote(dir: string, cfg: GpgConfig,
                  note: string): tuple[code: int, msg: string] =
  ## Load the log of `dir` with `note` as the checkpoint of this checkout, and
  ## return the refusal, with code 0 for none. The pins go first: a checkpoint
  ## equal to the pinned one is not verified again.
  writeFile(logDir(dir) / localWriter(dir, create = false) / CheckpointName, note)
  forgetPins(dir)
  refusal(proc() = discard loadVaultLog(dir, cfg))

proc writeDigestLog(dir: string, leaves: seq[string], lineId: string) =
  ## Write `leaves` as the whole log of this checkout, under a line that holds
  ## the SHA-256 of the checkpoint text. That is what `signer = none` asks for,
  ## so a test can write such a log by hand. `lineId` is the key id of the line.
  let origin = originFor(localWriter(dir, create = false))
  let text = checkpointText(Checkpoint(origin: origin, size: leaves.len,
                                       root: treeRoot(hashesOf(leaves))))
  let own = logDir(dir) / localWriter(dir, create = false)
  writeFile(own / "tail", leaves.join("\n") & "\n")
  writeFile(own / CheckpointName, noteText(text, [
    NoteSig(name: origin, keyId: lineId, sig: sha256Raw(text))]))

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

  # The writer id, the pinned checkpoint and the clock land under
  # NIMVAULT_STATE_DIR.
  var remembered: seq[string] = @[]
  for path in walkDirRec(stateA):
    remembered.add(path.extractFilename)
  doAssert "writer" in remembered and "pins" in remembered and
           "clock" in remembered, $remembered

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
  let restarted = loadVaultLog(repo, cfg)
  doAssert restarted.clock == log.clock + 1,
    "a reset continues the clock: " & $log.clock & " then " & $restarted.clock
  doAssert clean(logDrift(restarted, diskState(repo)))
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
  # status trusts the same files, so it takes the same guard.
  let viaStatus = refusal(proc() = discard statusReport(repo, cfg))
  doAssert viaStatus.code == 2 and ("changed " & rel) in viaStatus.msg,
    "status: " & viaStatus.msg
  doAssert drift(repo, cfg).changed == @[rel],
    "a refused status must not sign the file it refused"
  let ck = checkVault(repo, cfg)
  doAssert named(ck.problems, "vault log: changed " & rel), $ck.problems
  echo "PASS: a payload put back to an older copy stops get, unseal, seal and status"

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
  let vdir = vaultDir(repo)
  let rel = payloadOf(repo, cfg, files[0])
  let other = payloadOf(repo, cfg, files[1])
  let otherBytes = readFile(vdir / other)
  let own = logDir(repo) / localWriter(repo, create = false)
  let cpBytes = readFile(own / CheckpointName)
  let tailBytes = readFile(own / "tail")

  # A payload by its name and by its bytes. No `a/` fragment carries its id, so
  # it is not what a writer with no secret key leaves.
  let stray = "0123456789abcdef" & cfg.blobExt
  copyFile(vdir / rel, vdir / stray)
  let d = drift(repo, cfg)
  doAssert d.stray == @[stray] and d.unlogged.len == 0, $d
  doAssert d.contradicts == 1, "a stray file stops a command: " & $d

  # The edit gives the seal something to write and the unseal something to
  # overwrite. Neither happens.
  writeFile(files[1], "b edited beside a stray file")
  let why = "not in the log " & stray
  stopped("get", why, proc() = discard get(repo, files[0], cfg))
  stopped("unseal", why, proc() = unseal(repo, cfg))
  stopped("seal", why, proc() = seal(repo, cfg))
  doAssert readFile(files[1]) == "b edited beside a stray file",
    "a refused unseal must leave the plaintext as it is"
  doAssert readFile(vdir / other) == otherBytes,
    "a refused seal must leave the payload as it is"

  # A check reports the file with a key and without one.
  var pub = cfg
  pub.publicOnly = true
  for reader in [cfg, pub]:
    let ck = checkVault(repo, reader)
    doAssert ck.keyless == reader.publicOnly, "keyless: " & $ck.keyless
    doAssert named(ck.problems, "vault log: " & stray & " is not in the log"),
      $ck.problems
  let report = logReport(repo, cfg)
  doAssert ("  not in the log " & stray) in report.splitLines(), report
  doAssert readFile(own / CheckpointName) == cpBytes,
    "a refused command and a check must sign nothing"
  doAssert readFile(own / "tail") == tailBytes,
    "a refused command and a check must append no leaf"
  echo "PASS: a file no leaf names stops get, unseal and seal, and check names it"

  doAssert logAccept(repo, cfg) == 1
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  doAssert logProblems(checkVault(repo, cfg).problems).len == 0
  seal(repo, cfg)
  doAssert get(repo, files[1], cfg) == "b edited beside a stray file"
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  removeDir(repo)
  echo "PASS: log accept signs a stray file and the next seal goes through"

block copiedRecordIsRefused:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let vdir = vaultDir(repo)
  let rel = payloadOf(repo, cfg, files[0])
  let cpPath = logDir(repo) / localWriter(repo, create = false) / CheckpointName
  let cpBytes = readFile(cpPath)

  # The signature of a record covers what is inside it and not the name of the
  # file. A copy under another name therefore verifies and loads as one more
  # record of the entry, and the log is what says that nobody wrote it.
  let planted = "e/0123456789abcdef" & cfg.blobExt
  copyFile(vdir / ("e/" & rel), vdir / planted)
  var loaded = 0
  for e in loadManifest(repo, verifySig = true, cfg = cfg):
    if resolvePath(cfg, e.path) == files[0]:
      inc loaded
  doAssert loaded == 2, "a copied record loads beside the original: " & $loaded

  let d = drift(repo, cfg)
  doAssert d.stray == @[planted] and d.unlogged.len == 0, $d
  let why = "not in the log " & planted
  stopped("get", why, proc() = discard get(repo, files[0], cfg))
  stopped("unseal", why, proc() = unseal(repo, cfg))
  stopped("seal", why, proc() = seal(repo, cfg))
  doAssert readFile(cpPath) == cpBytes, "a refused command must sign nothing"

  removeFile(vdir / planted)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  doAssert get(repo, files[0], cfg) == "value of a.txt"
  removeDir(repo)
  echo "PASS: a signed record copied to another name stops get, unseal and seal"

block publicWriterFilesAreUnlogged:
  let (repo, cfg, files) = newVault(["a.txt"])
  discard logInit(repo, cfg)
  let cpPath = logDir(repo) / localWriter(repo, create = false) / CheckpointName
  let cpBytes = readFile(cpPath)

  # A writer with no secret key adds one file. It can sign neither a record
  # nor a checkpoint, so it leaves a fragment and a payload that no leaf names.
  var pub = cfg
  pub.publicOnly = true
  let note = repo / "secrets" / "ci.txt"
  writeFile(note, "from a runner")
  let before = diskState(repo)
  add(repo, note, pub)
  let after = diskState(repo)
  var added: seq[string] = @[]
  for path in after.keys:
    if path notin before:
      added.add(path)
  added.sort()
  doAssert added.len == 2, $added
  let fragment = if added[0].startsWith("a/"): added[0] else: added[1]
  doAssert fragment.startsWith("a/") and fragment[2 .. ^1] in added, $added
  let d = drift(repo, cfg)
  doAssert d.unlogged == added and d.contradicts == 0, $d

  # They stop no keyed read of another entry.
  doAssert get(repo, files[0], cfg) == "value of a.txt"
  removeFile(files[0])
  unseal(repo, cfg)
  doAssert readFile(files[0]) == "value of a.txt"
  let states = statusReport(repo, cfg)
  doAssert "[in-sync]" in states, states

  # The check with a key reports both until a keyed writer takes them over. The
  # check without a key lets the files of such a writer pass.
  let keyed = checkVault(repo, cfg)
  let report = logReport(repo, cfg)
  for path in added:
    doAssert named(keyed.problems, "vault log: " & path & " is not in the log"),
      $keyed.problems
    doAssert ("  unsigned, not in the log " & path) in report.splitLines(), report
  let keyless = checkVault(repo, pub)
  doAssert keyless.keyless and keyless.anchor == "log", keyless.anchor
  doAssert keyless.problems.len == 0, $keyless.problems
  doAssert readFile(cpPath) == cpBytes,
    "a writer with no secret key, a read and a check must sign nothing"
  echo "PASS: a public-key writer's files stop no read and the keyed check names them"

  # A keyed seal signs what it wrote and leaves these two unsigned.
  # `rotate --adopt` writes the fragment again as a signed record and logs the
  # record and the payload.
  writeFile(files[0], "edited beside an unsigned fragment")
  seal(repo, cfg)
  let beside = drift(repo, cfg)
  doAssert beside.unlogged == added and beside.contradicts == 0, $beside
  rotate(repo, cfg, adopt = true)
  doAssert clean(drift(repo, cfg)), $drift(repo, cfg)
  doAssert not fileExists(vaultDir(repo) / fragment),
    "an adopted fragment is replaced by a record"
  doAssert get(repo, note, cfg) == "from a runner"
  let ck = checkVault(repo, cfg)
  doAssert ck.problems.len == 0, $ck.problems
  removeDir(repo)
  echo "PASS: a seal leaves an unsigned fragment unlogged and rotate --adopt logs it"

block contradictionStopsEveryGuardedCommand:
  let (repo, cfg, files) = newVault(["a.txt", "b.txt"])
  discard logInit(repo, cfg)
  let rel = payloadOf(repo, cfg, files[0])
  let blob = vaultDir(repo) / rel
  let good = readFile(blob)
  let cpPath = logDir(repo) / localWriter(repo, create = false) / CheckpointName
  let cpBytes = readFile(cpPath)
  let names = vaultFiles(repo)

  # Every report works while the files match the log, so each refusal below is
  # about the one byte that is added to one payload.
  let states = statusReport(repo, cfg)
  doAssert "[in-sync]" in states, states
  let entries = listReport(repo, cfg)
  doAssert "a.txt" in entries and "b.txt" in entries, entries
  let readers = whoReport(repo, cfg)
  doAssert keyId in readers, readers

  writeFile(blob, good & "x")
  let held = diskState(repo)
  let extra = repo / "secrets" / "extra.txt"
  writeFile(extra, "never stored")
  let tree = repo / "secrets" / "tree"
  createDir(tree)
  writeFile(tree / "one.txt", "never stored")
  let moved = repo / "secrets" / "moved.txt"
  let why = "changed " & rel

  # The reports print what the records say. A record that was put back would
  # make them print an old state, so they take the guard of a read.
  stopped("status", why, proc() = discard statusReport(repo, cfg))
  stopped("list", why, proc() = discard listReport(repo, cfg))
  stopped("who", why, proc() = discard whoReport(repo, cfg))
  # The other commands. The second entry has nothing to do with the changed
  # payload, and a command that names it stops as well.
  stopped("get", why, proc() = discard get(repo, files[1], cfg))
  stopped("unseal", why, proc() = unseal(repo, cfg))
  stopped("seal", why, proc() = seal(repo, cfg))
  stopped("add", why, proc() = add(repo, extra, cfg))
  stopped("add-dir", why, proc() = addDir(repo, tree, cfg))
  stopped("rm", why, proc() = remove(repo, files[1], cfg))
  stopped("mv", why, proc() = move(repo, files[1], moved, cfg))
  stopped("rotate", why, proc() = rotate(repo, cfg))
  stopped("gc", why, proc() = gc(repo, cfg))
  stopped("lock", why, proc() = lockPlaintext(repo, cfg))
  doAssert diskState(repo) == held and vaultFiles(repo) == names,
    "a refused command must write nothing under .vault"
  doAssert readFile(cpPath) == cpBytes, "a refused command must sign nothing"
  doAssert readFile(files[0]) == "value of a.txt" and
           readFile(files[1]) == "value of b.txt" and not fileExists(moved),
    "a refused command must leave the plaintext where it is"

  # With paths named, who reads the wrap rules and opens nothing.
  let byRule = whoReport(repo, cfg, @[files[0]])
  doAssert "a.txt" in byRule and keyId in byRule, byRule
  echo "PASS: one file that contradicts the log stops every guarded command"

  # `log accept` has two uses, and the refusal says so: after a merge, and
  # after a command that stopped between its write and its leaf.
  let told = oneLine(refusal(proc() = discard statusReport(repo, cfg)).msg)
  doAssert told.endsWith("`nimvault log accept` signs the files as they are: " &
    "after a merge you resolved by hand, or after a command that was stopped " &
    "before it could log what it wrote."), told

  writeFile(blob, good)
  let restored = statusReport(repo, cfg)
  doAssert "[in-sync]" in restored and "[modified]" notin restored, restored
  removeDir(repo)
  echo "PASS: the refusal says when log accept is the way out"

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

  # The edit goes near the end of the line, inside the signature. The four
  # bytes that open the line are the key id, which the next block covers. A
  # checkpoint equal to the pinned one is not verified again, so the pins go
  # first.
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

block checkpointLinesCountByNameAndKeyId:
  # The same rules hold for a gpg signature and for the digest line of
  # `signer = none`.
  for signer in ["gpg", "none"]:
    let dir = dummyVault(3)
    let cfg = GpgConfig(recipient: keyId, root: dir, signer: signer)
    doAssert initLog(dir, cfg) == 3
    let cpPath = logDir(dir) / localWriter(dir, create = false) / CheckpointName
    let good = readFile(cpPath)
    let (_, sigs, text) = checkpointOf(cpPath)
    doAssert sigs.len == 1, $sigs.len
    let mine = sigs[0]
    doAssert noteText(text, [mine]) == good,
      "the note built from its own parts must be the note on disk"

    # The key id says which key of the config made the line. With one of its
    # four bytes changed the line is from no signer of this vault, although
    # the signature that follows the key id still verifies.
    for i in 0 .. 3:
      var other = mine
      other.keyId[i] = char(ord(other.keyId[i]) xor 1)
      let got = loadWithNote(dir, cfg, noteText(text, [other]))
      doAssert got.code == 2 and "no signature line is from a signer" in got.msg,
        &"signer {signer}, byte {i} of the key id changed: code {got.code}, {got.msg}"

    # A line under another name, or under this name with a key id the config
    # does not yield, is from a key this vault does not know. It counts for
    # nothing: it harms no line beside it, and alone it signs nothing.
    let witness = NoteSig(name: "witness.example", keyId: mine.keyId,
                          sig: "a signature nobody here can check")
    var unknown = NoteSig(name: mine.name, keyId: mine.keyId,
                          sig: "a signature nobody here can check")
    unknown.keyId[0] = char(ord(unknown.keyId[0]) xor 1)
    for extra in [witness, unknown]:
      let first = loadWithNote(dir, cfg, noteText(text, [extra, mine]))
      doAssert first.code == 0,
        &"signer {signer}, a line of {extra.name} before its own: {first.msg}"
      let last = loadWithNote(dir, cfg, noteText(text, [mine, extra]))
      doAssert last.code == 0,
        &"signer {signer}, a line of {extra.name} after its own: {last.msg}"
      let alone = loadWithNote(dir, cfg, noteText(text, [extra]))
      doAssert alone.code == 2 and
               "no signature line is from a signer" in alone.msg,
        &"signer {signer}, a line of {extra.name} alone: code {alone.code}, {alone.msg}"

    # A line that names a key of this vault has to verify, whatever the lines
    # beside it do.
    var bad = mine
    let at = bad.sig.len - 1
    bad.sig[at] = char(ord(bad.sig[at]) xor 1)
    let goodFirst = loadWithNote(dir, cfg, noteText(text, [mine, bad]))
    doAssert goodFirst.code == 2 and
             "signature verification failed" in goodFirst.msg,
      &"signer {signer}, a good line and a bad one: code {goodFirst.code}, {goodFirst.msg}"
    let badFirst = loadWithNote(dir, cfg, noteText(text, [bad, mine]))
    doAssert badFirst.code == 2 and
             "signature verification failed" in badFirst.msg,
      &"signer {signer}, a bad line and a good one: code {badFirst.code}, {badFirst.msg}"

    # A writer signs once, so a note with many lines under its key is not one
    # it wrote. Four are read and five are not.
    let four = loadWithNote(dir, cfg, noteText(text, [mine, mine, mine, mine]))
    doAssert four.code == 0, &"signer {signer}, four lines: {four.msg}"
    let five = loadWithNote(dir, cfg,
                            noteText(text, [mine, mine, mine, mine, mine]))
    doAssert five.code == 2 and "5 signature lines" in five.msg,
      &"signer {signer}, five lines: code {five.code}, {five.msg}"

    let again = loadWithNote(dir, cfg, good)
    doAssert again.code == 0, &"signer {signer}, the note as written: {again.msg}"
    removeDir(dir)
  echo "PASS: a checkpoint line counts by name and key id and then has to verify"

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

block resetContinuesTheClock:
  let dir = dummyVault(3)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  let vdir = dir / ".vault"
  doAssert initLog(dir, cfg) == 3
  let first = localWriter(dir, create = false)
  writeFile(vdir / dummyName(0), "edited by the first checkout")
  doAssert acceptLog(dir, cfg) == 1
  let stateB = createTempDir("nimvault_log_", "_state")
  try:
    putEnv("NIMVAULT_STATE_DIR", stateB)
    writeFile(vdir / dummyName(1), "edited by the second checkout")
    doAssert acceptLog(dir, cfg) == 1
  finally:
    putEnv("NIMVAULT_STATE_DIR", stateA)
  let writers = writerIdsOf(dir)
  doAssert writers.len == 2 and first in writers, $writers
  var highest = 0
  for w in writers:
    for line in leavesOnDisk(dir, w):
      let p = parseLeaf(line)
      doAssert p.ok, line
      highest = max(highest, p.leaf.clock)
  doAssert highest == 3, "three writes stamp 1, 2 and 3, not " & $highest

  # The reset is the first time the first checkout reads the log of the second
  # one, so the highest clock comes from a log that it replaces.
  doAssert logInit(dir, cfg, reset = true) == 3
  doAssert writerIdsOf(dir) == @[first], "a reset leaves one log, its own"
  let leaves = leavesOnDisk(dir, first)
  doAssert leaves.len == 3, $leaves
  for line in leaves:
    let p = parseLeaf(line)
    doAssert p.ok and p.leaf.put and p.leaf.clock == highest + 1,
      "a leaf of the new log comes after clock " & $highest & ": " & line
  let log = loadVaultLog(dir, cfg)
  doAssert log.clock == highest + 1, $log.clock
  doAssert clean(logDrift(log, diskState(dir))), $logDrift(log, diskState(dir))

  writeFile(vdir / dummyName(2), "edited after the reset")
  doAssert acceptLog(dir, cfg) == 1
  doAssert loadVaultLog(dir, cfg).clock == highest + 2
  removeDir(stateB)
  removeDir(dir)
  echo "PASS: a log that is started again continues the clock of the logs it replaces"

block clockStopsAtItsLimit:
  # With `signer = none` the test can write any leaf into a log and sign it.
  let dir = dummyVault(2)
  let cfg = GpgConfig(recipient: keyId, root: dir, signer: "none")
  doAssert initLog(dir, cfg) == 2
  let w = localWriter(dir, create = false)
  let cpPath = logDir(dir) / w / CheckpointName
  let leaves = leavesOnDisk(dir, w)
  let lineId = checkpointOf(cpPath).sigs[0].keyId

  # A leaf past the limit is in the tree and says nothing: it neither
  # contradicts the file it names nor moves the clock.
  let past = leafLine(LogLeaf(clock: int(MaxClock) + 1, time: 1700000000,
    put: true, hash: sha256sumBytes("no file holds this"), path: dummyName(0)))
  writeDigestLog(dir, leaves & @[past], lineId)
  forgetPins(dir)
  var log = loadVaultLog(dir, cfg)
  doAssert log.writers[0].leaves.len == 3 and log.clock == 1, $log.clock
  doAssert clean(logDrift(log, diskState(dir))), $logDrift(log, diskState(dir))

  # A leaf at the limit counts, and nothing can come after it.
  let atLimit = leafLine(LogLeaf(clock: int(MaxClock), time: 1700000000,
    put: true, hash: sha256sumBytes(dummyBody(0)), path: dummyName(0)))
  writeDigestLog(dir, leaves & @[atLimit], lineId)
  forgetPins(dir)
  log = loadVaultLog(dir, cfg)
  doAssert log.clock == int(MaxClock), $log.clock
  doAssert clean(logDrift(log, diskState(dir))), $logDrift(log, diskState(dir))
  let cpBytes = readFile(cpPath)
  writeFile(dir / ".vault" / dummyName(1), "edited")
  let full = refusal(proc() = discard acceptLog(dir, cfg))
  doAssert full.code == 1 and "clock is at its limit" in full.msg,
    "code " & $full.code & ": " & full.msg
  doAssert readFile(cpPath) == cpBytes, "a refused append must sign nothing"
  removeDir(dir)
  echo "PASS: a leaf past the clock limit says nothing and no append goes past it"

block acceptReturnsWhatItSigned:
  let dir = dummyVault(4)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  let vdir = dir / ".vault"
  doAssert initLog(dir, cfg) == 4
  let w = localWriter(dir, create = false)

  # A new file, an edited one and two that are gone, in no order of the names.
  writeFile(vdir / dummyName(9), dummyBody(9))
  removeFile(vdir / dummyName(3))
  writeFile(vdir / dummyName(2), "edited")
  removeFile(vdir / dummyName(1))
  let want: seq[LogChange] = @[
    (path: dummyName(1), hash: ""),
    (path: dummyName(2), hash: sha256sumBytes("edited")),
    (path: dummyName(3), hash: ""),
    (path: dummyName(9), hash: sha256sumBytes(dummyBody(9)))]
  let signed = logAcceptChanges(dir, cfg)
  doAssert signed == want,
    "what was signed, by path and with no hash for a removal: " & $signed

  # The list is what the log holds after it: one leaf each, in that order.
  let leaves = leavesOnDisk(dir, w)
  doAssert leaves.len == 4 + want.len, $leaves.len
  for i, c in want:
    let p = parseLeaf(leaves[4 + i])
    doAssert p.ok and p.leaf.path == c.path and p.leaf.hash == c.hash and
             p.leaf.put == (c.hash.len > 0), leaves[4 + i]
  let log = loadVaultLog(dir, cfg)
  doAssert dummyName(1) in log.removed and dummyName(3) in log.removed,
    $log.removed
  doAssert clean(logDrift(log, diskState(dir))), $logDrift(log, diskState(dir))
  doAssert logAcceptChanges(dir, cfg).len == 0,
    "nothing differs, so nothing is signed"

  # With a path named, that one alone is signed and returned.
  writeFile(vdir / dummyName(0), "edited as well")
  writeFile(vdir / dummyName(2), "edited again")
  let byName = logAcceptChanges(dir, cfg, only = @[dummyName(2)])
  doAssert byName.len == 1 and byName[0].path == dummyName(2) and
           byName[0].hash == sha256sumBytes("edited again"), $byName
  let left = drift(dir, cfg)
  doAssert left.changed == @[dummyName(0)] and left.contradicts == 1, $left
  doAssert logAccept(dir, cfg) == 1, "logAccept returns the length of that list"
  doAssert clean(drift(dir, cfg)), $drift(dir, cfg)
  removeDir(dir)
  echo "PASS: log accept returns what it signed, sorted by path"

block nameNoLeafCanHold:
  let dir = dummyVault(2)
  let cfg = GpgConfig(recipient: keyId, root: dir)
  let vdir = dir / ".vault"
  doAssert initLog(dir, cfg) == 2
  # A leaf is one line, so a file whose name holds a control character has no
  # way into the log.
  let odd = "tab\tname.gpg"
  try:
    writeFile(vdir / odd, "a file no leaf can name")
  except IOError:
    removeDir(dir)
    echo "SKIP: a file name no leaf can hold (this file system refuses a tab)"
    break nameNoLeafCanHold
  writeFile(vdir / dummyName(1), "edited")
  let cpPath = logDir(dir) / localWriter(dir, create = false) / CheckpointName
  let cpBytes = readFile(cpPath)

  # Named, it is an error, and the path named beside it is not signed either.
  let alone = refusal(proc() = discard logAccept(dir, cfg, only = @[odd]))
  doAssert alone.code == 1 and "cannot be logged" in alone.msg,
    "code " & $alone.code & ": " & alone.msg
  let beside = refusal(proc() = discard logAccept(dir, cfg,
                                                  only = @[dummyName(1), odd]))
  doAssert beside.code == 1 and "cannot be logged" in beside.msg,
    "code " & $beside.code & ": " & beside.msg
  doAssert readFile(cpPath) == cpBytes, "a refused accept must sign nothing"

  # Not named, it is left out and still stops a command.
  doAssert logAccept(dir, cfg) == 1
  let d = drift(dir, cfg)
  doAssert d.stray == @[odd] and d.contradicts == 1, $d
  stopped("a guarded command", "not in the log " & odd,
          proc() = discard beginLog(dir, cfg))
  removeDir(dir)
  echo "PASS: a file no leaf can name is never signed and stays stray"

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
  # The vault moves to `signer = none`. That changes the seal key, so the seal
  # writes every record again.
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

block notesAndNamesTakeNoOtherFormOfUtf8:
  # This block needs neither key nor vault. It runs after the cleanup, so a
  # failure here hides no other block and leaves nothing behind.
  #
  # RFC 3629 forbids more than a broken sequence: the surrogates of UTF-16, a
  # character in more bytes than it needs, and a number above U+10FFFF. A
  # reader that takes one accepts a note that a strict reader of the same
  # format refuses. The characters at the edges of those ranges are fine.
  for good in ["\uD7FF", "\uE000", "\u0800", "\xF0\x90\x80\x80",
               "\xF4\x8F\xBF\xBF"]:
    doAssert parseNote(noteWith("a" & good & "b\n", "a" & good & "b")).ok,
      "the bytes " & toHexLower(good) & " are one character and must be accepted"
  var taken: seq[string] = @[]
  for bad in ["\xED\xA0\x80", "\xE0\x80\x8A", "\xF0\x80\x80\xAF",
              "\xF4\x90\x80\x80"]:
    if parseNote(noteWith("a" & bad & "b\n", "name.example")).ok:
      taken.add(toHexLower(bad) & " in the text of a note")
    if validName("a" & bad & "b"):
      taken.add(toHexLower(bad) & " in a name")
    if parseNote(noteWith("text\n", "a" & bad & "b")).ok:
      taken.add(toHexLower(bad) & " in the name of a signature line")
  doAssert taken.len == 0, "bytes that are not UTF-8 are accepted: " & taken.join(", ")
  echo "PASS: notes and names refuse surrogates, overlong forms and numbers above U+10FFFF"

echo "All vault log tests passed."
