## RFC 9162 Merkle tree hashing, the C2SP checkpoint and signed-note text
## formats, and the C2SP tlog-tiles layout.
##
## A log is a sequence of leaves. A leaf hashes to `SHA-256(0x00 || leaf)`,
## an interior node to `SHA-256(0x01 || left || right)`, and the tree over `n`
## leaves splits at the largest power of two below `n` (RFC 9162 section 2.1,
## doi:10.17487/RFC9162). The root therefore commits to every leaf and to
## their order, and the root over the first `m` leaves is a function of those
## leaves alone: a log that only grows keeps every earlier root reachable.
##
## A checkpoint (c2sp.org/tlog-checkpoint) is three lines: the origin, the
## decimal size and the base64 root. A signed note (c2sp.org/signed-note) is
## that text, a blank line and one signature line per signer.
##
## Tiles (c2sp.org/tlog-tiles) store the tree 256 hashes to a file, and the
## leaves 256 to a bundle with a big-endian uint16 length before each one.
## Nothing here touches a key: signing is the caller's business.

import std/[base64, strutils]
from std/unicode import Rune, runes, isWhiteSpace, `$`
import checksums/sha2

const
  HashLen* = 32
  TileWidth* = 256
    ## Hashes in a full tile and entries in a full bundle.
  MaxEntryLen* = 65535
    ## The longest leaf a bundle can length-prefix.
  NoteDash* = "\xE2\x80\x94 "
    ## U+2014 and a space, which open every signature line of a note.
  MaxNoteSigs* = 64
    ## The most signature lines a note may carry. A reader that took any
    ## number would do unbounded work for one file.

type
  Checkpoint* = object
    origin*: string
    size*: int
    root*: string         ## 32 raw bytes
  NoteSig* = object
    name*: string
    keyId*: string        ## 4 raw bytes
    sig*: string          ## the bytes after the key id
  TileFile* = tuple[path, data: string]

proc sha256Raw*(parts: varargs[string]): string =
  ## SHA-256 over the parts in order, as 32 raw bytes.
  var ctx = initSha_256()
  for p in parts:
    if p.len > 0:
      ctx.update(p)
  let d = ctx.digest()
  result = newString(HashLen)
  for i in 0 ..< HashLen:
    result[i] = char(d[i])

proc leafHash*(leaf: string): string =
  sha256Raw("\x00", leaf)

proc nodeHash*(left, right: string): string =
  sha256Raw("\x01", left, right)

proc treeRoot*(hashes: openArray[string]): string =
  ## The RFC 9162 root over leaf hashes. The empty tree hashes to SHA-256 of
  ## nothing. Complete subtrees are folded as they fill, so the cost is one
  ## node hash per leaf.
  if hashes.len == 0:
    return sha256Raw("")
  var stack: seq[tuple[height: int, hash: string]] = @[]
  for h in hashes:
    var cur = (height: 0, hash: h)
    while stack.len > 0 and stack[^1].height == cur.height:
      let left = stack.pop()
      cur = (height: cur.height + 1, hash: nodeHash(left.hash, cur.hash))
    stack.add(cur)
  result = stack[^1].hash
  for i in countdown(stack.len - 2, 0):
    result = nodeHash(stack[i].hash, result)

proc toHexLower*(raw: string): string =
  for c in raw:
    result.add(toHex(ord(c), 2).toLowerAscii())

proc b64*(raw: string): string =
  ## RFC 4648 section 4 base64 with padding, as notes carry hashes.
  base64.encode(raw)

proc unb64*(text: string): tuple[ok: bool, raw: string] =
  ## Canonical padded base64 only: a decoder that accepts two spellings of
  ## the same bytes lets two different notes carry the same signature.
  if text.len == 0 or text.len mod 4 != 0:
    return (false, "")
  for c in text:
    if c notin {'A'..'Z', 'a'..'z', '0'..'9', '+', '/', '='}:
      return (false, "")
  var raw = ""
  try:
    raw = base64.decode(text)
  except ValueError:
    return (false, "")
  if base64.encode(raw) != text:
    return (false, "")
  (true, raw)

proc strictUtf8(s: string): bool =
  ## Well-formed UTF-8 as the Unicode standard defines it (table 3-7): no
  ## overlong form, no surrogate and nothing above U+10FFFF. `validateUtf8`
  ## in the standard library takes some of each.
  var i = 0
  while i < s.len:
    let lead = ord(s[i])
    var more = 0
    var low = 0x80
    var high = 0xbf
    case lead
    of 0x00 .. 0x7f: discard
    of 0xc2 .. 0xdf: more = 1
    of 0xe0: (more, low) = (2, 0xa0)
    of 0xed: (more, high) = (2, 0x9f)
    of 0xe1 .. 0xec, 0xee, 0xef: more = 2
    of 0xf0: (more, low) = (3, 0x90)
    of 0xf1 .. 0xf3: more = 3
    of 0xf4: (more, high) = (3, 0x8f)
    else: return false
    if i + more >= s.len:
      return false
    for k in 1 .. more:
      let c = ord(s[i + k])
      if c < low or c > high:
        return false
      low = 0x80
      high = 0xbf
    i += more + 1
  true

proc controlRune(c: int32): bool =
  ## C0 and C1 control characters and DEL. The signed-note text rules name
  ## the ones below U+0020; the rest are refused as well, as the reference
  ## reader does.
  c < 0x20 or (c >= 0x7f and c <= 0x9f)

proc validName*(name: string): bool =
  ## A key name or an origin: not empty, valid UTF-8, no plus, no control
  ## character and no space of any script.
  if name.len == 0 or not strictUtf8(name):
    return false
  for r in name.runes:
    let c = int32(r)
    if controlRune(c) or c == 0x2b or isWhiteSpace(r):
      return false
  true

proc shown*(name: string): string =
  ## `name` for a terminal: control characters, and every byte above ASCII
  ## of a name that is not UTF-8, become `\xNN`. A file name that a commit
  ## brought can then not move the cursor or wipe a line of a report.
  proc escaped(bytes: string): string =
    for c in bytes:
      result.add("\\x" & toHex(ord(c), 2).toLowerAscii())
  if strictUtf8(name):
    for r in name.runes:
      result.add(if controlRune(int32(r)): escaped($r) else: $r)
  else:
    for c in name:
      result.add(if c < ' ' or c >= '\x7f': escaped($c) else: $c)

proc checkpointText*(c: Checkpoint): string =
  c.origin & "\n" & $c.size & "\n" & b64(c.root) & "\n"

proc parseCheckpoint*(text: string): tuple[ok: bool, cp: Checkpoint] =
  ## The checkpoint a note text spells. Extension lines are refused: this
  ## log writes none, and a reader that skipped one would accept text it does
  ## not understand.
  if not text.endsWith("\n"):
    return
  let lines = text[0 ..< text.len - 1].split('\n')
  if lines.len != 3:
    return
  if not validName(lines[0]):
    return
  let sizeText = lines[1]
  if sizeText.len == 0 or sizeText.len > 18:
    return
  for c in sizeText:
    if c notin {'0'..'9'}:
      return
  if sizeText.len > 1 and sizeText[0] == '0':
    return
  let root = unb64(lines[2])
  if not root.ok or root.raw.len != HashLen:
    return
  result.cp = Checkpoint(origin: lines[0], size: parseInt(sizeText), root: root.raw)
  result.ok = true

proc noteText*(text: string, sigs: openArray[NoteSig]): string =
  ## The signed note over `text`: the text, a blank line, the signature lines.
  result = text & "\n"
  for s in sigs:
    result.add(NoteDash & s.name & " " & b64(s.keyId & s.sig) & "\n")

proc parseNote*(note: string): tuple[ok: bool, text: string, sigs: seq[NoteSig]] =
  ## The text and signature lines of a note. The text runs to the last blank
  ## line. Bytes that are not UTF-8, a control character other than newline,
  ## a missing signature, a malformed signature line or more than
  ## `MaxNoteSigs` lines refuse the whole note.
  if not strictUtf8(note):
    return
  for r in note.runes:
    let c = int32(r)
    if c != 0x0a and controlRune(c):
      return
  let split = note.rfind("\n\n")
  if split < 1:
    return
  let body = note[0 .. split]
  let rest = note[split + 2 .. ^1]
  if rest.len == 0 or not rest.endsWith("\n"):
    return
  var sigs: seq[NoteSig] = @[]
  for line in rest[0 ..< rest.len - 1].split('\n'):
    if not line.startsWith(NoteDash):
      return
    let fields = line[NoteDash.len .. ^1].split(' ')
    if fields.len != 2 or not validName(fields[0]):
      return
    let payload = unb64(fields[1])
    if not payload.ok or payload.raw.len <= 4 or sigs.len >= MaxNoteSigs:
      return
    sigs.add(NoteSig(name: fields[0], keyId: payload.raw[0 ..< 4],
                     sig: payload.raw[4 .. ^1]))
  result = (true, body, sigs)

proc pathElements*(index: int): string =
  ## `<N>` as three-digit groups, all but the last prefixed `x`:
  ## 1234067 is `x001/x234/067`.
  var digits = $index
  while digits.len mod 3 != 0:
    digits = "0" & digits
  let groups = digits.len div 3
  for g in 0 ..< groups:
    if g > 0:
      result.add('/')
    if g < groups - 1:
      result.add('x')
    result.add(digits[g * 3 ..< g * 3 + 3])

proc tilePath*(level, index, width: int): string =
  ## `tile/<L>/<N>` for a full tile, `tile/<L>/<N>.p/<W>` for a partial one.
  result = "tile/" & $level & "/" & pathElements(index)
  if width != TileWidth:
    result.add(".p/" & $width)

proc entriesPath*(index, width: int): string =
  result = "tile/entries/" & pathElements(index)
  if width != TileWidth:
    result.add(".p/" & $width)

proc encodeBundle*(entries: openArray[string]): string =
  ## Each entry behind its big-endian uint16 length.
  for e in entries:
    doAssert e.len <= MaxEntryLen
    result.add(char((e.len shr 8) and 0xff))
    result.add(char(e.len and 0xff))
    result.add(e)

proc tileFiles*(leaves: openArray[string]): seq[TileFile] =
  ## Every entry bundle and hash tile of the tree over `leaves`, by store
  ## path. Hash `i` of level `l` is the root over leaves
  ## `[i * 256^l, (i + 1) * 256^l)`, so a level holds only complete subtrees
  ## and its last tile is partial unless the count divides by 256.
  var b = 0
  while b * TileWidth < leaves.len:
    let lo = b * TileWidth
    let hi = min(leaves.len, lo + TileWidth)
    result.add((entriesPath(b, hi - lo), encodeBundle(leaves.toOpenArray(lo, hi - 1))))
    inc b
  var level: seq[string] = @[]
  for leaf in leaves:
    level.add(leafHash(leaf))
  var l = 0
  while level.len > 0:
    var t = 0
    while t * TileWidth < level.len:
      let lo = t * TileWidth
      let hi = min(level.len, lo + TileWidth)
      var data = newStringOfCap((hi - lo) * HashLen)
      for i in lo ..< hi:
        data.add(level[i])
      result.add((tilePath(l, t, hi - lo), data))
      inc t
    var up: seq[string] = @[]
    for i in 0 ..< level.len div TileWidth:
      up.add(treeRoot(level.toOpenArray(i * TileWidth, (i + 1) * TileWidth - 1)))
    level = up
    inc l
