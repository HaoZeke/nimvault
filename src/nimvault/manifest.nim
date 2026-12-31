## Vault manifest operations: entry types, load/save, ID generation.

import std/[os, strutils, strformat, sysrand, tables, sets, sequtils, algorithm,
            options]
import ./gpg
import ./crypto
import ./dek
from ./fsat import burnString
from ./tlog import shown
from ./vaultrepo import gitCapture

type
  EntryKind* = enum
    ## The manifest stores the entry kind as text.
    ##
    ## .. raw:: html
    ##
    ##    <dl>
    ##      <dt id="ekFile"><code>ekFile</code></dt><dd>A regular file, stored as <code>file</code>.</dd>
    ##      <dt id="ekDir"><code>ekDir</code></dt><dd>A directory, stored as <code>dir</code>.</dd>
    ##    </dl>
    ekFile = "file",    ## Regular file entry
    ekDir = "dir"      ## Directory entry
  ## hash = SHA-256 of ciphertext blob; contentHash = SHA-256 of plaintext (optional, v4+).
  VaultEntry* = tuple[id, path, hash: string, kind: EntryKind, contentHash: string]
  ## An unsigned `.vault/a/` fragment a keyed load refused to trust.
  AppendSkip* = tuple[id, path, msg: string]

const SealKeyHeader* = "# vault-seal-key"
  ## Comment header, so every older reader skips it as a comment.
const EnvelopeHeader* = "# vault-envelope"
  ## Set when this vault has per-file data keys. `check` uses it to refuse
  ## a vault whose blobs still match but whose key file is gone.
const EntryDirName* = "e"
  ## Per-entry records. Two machines that add different files write different
  ## paths under here, so git can merge them. The combined manifest cannot.
const AppendDirName* = "a"
  ## Unsigned fragments from a writer that holds recipient public keys and no
  ## secret key. A keyed load does not trust these while a signature is
  ## required, unless that load was asked to adopt them. The same id or path
  ## in `e/` always wins.
const EntryHeader* = "# vault-entry-v7"
const WrapHeader* = "# vault-wrap"
  ## In a record: `wrapKey` of the settings it was sealed under. Every reader
  ## skips it as a comment.
const PartialHeader* = "# vault-unwrapped"
  ## In the stub: some record that does not state its settings may be older
  ## than the seal key says. The machine that changed the settings could not
  ## open it.
const BlobIndexName* = "blob-index"
const BlobIndexHeader* = "# nimvault-blob-index-v1"
const DigestHeader* = "# nimvault-digests-v1"

proc genId*(): string =
  ## 16-char random hex via cryptographic randomness.
  var buf: array[8, byte]
  doAssert urandom(buf)
  for b in buf:
    result.add(b.toHex(2).toLowerAscii())

proc isId*(s: string): bool =
  ## What `genId` returns. An id names files, so nothing else is one.
  if s.len != 16:
    return false
  for c in s:
    if c notin {'0'..'9', 'a'..'f'}:
      return false
  true

proc expandHome*(p: string): string =
  ## Expand ~ to $HOME in path strings.
  if p.startsWith("~/"):
    result = getHomeDir() / p[2..^1]
  else:
    result = p

proc resolvePath*(cfg: GpgConfig, path: string): string =
  ## Use the same base for a stored name and a command-line selector.
  ## With no configured root, a bare name is relative to the working directory.
  if cfg.root.len > 0:
    cfg.root / path
  elif path.len == 0 or path.isAbsolute or path.startsWith("~/"):
    expandHome(path)
  else:
    absolutePath(path)

proc storePath*(cfg: GpgConfig, absPath: string, repo: string): string =
  ## Convert an absolute path to the stored manifest format.
  ## When cfg.root is set, stores relative to root.
  ## Otherwise, stores with ~/ prefix if under HOME.
  if cfg.root.len > 0:
    relativePath(absPath, cfg.root, '/')
  elif absPath.startsWith(getHomeDir()):
    "~/" & relativePath(absPath, getHomeDir(), '/')
  else:
    absPath

proc isPathSafe*(cfg: GpgConfig, manifestPath: string): bool =
  ## Validate that a manifest path resolves within expected boundaries.
  ## Returns false for directory traversal attempts (e.g. ../../etc/passwd).
  when defined(windows):
    # A drive name is valid only on an explicit absolute path. A colon in a
    # component names a separate stream even if the path looks contained.
    let name = manifestPath.replace('\\', '/')
    if name.len == 0 or '\0' in name or ".." in name.split('/'): return false
    if name.isAbsolute:
      return cfg.root.len == 0 and name.len >= 3 and
        name[0].isAlphaAscii and name[1 .. 2] == ":/" and name.find(':', 2) < 0
    if ':' in name or name.startsWith("/"): return false
    let base = if cfg.root.len > 0: cfg.root else: getHomeDir()
    if cfg.root.len == 0 and not name.startsWith("~/"): return false
    let rel = relativePath(resolvePath(cfg, name), base, '/')
    rel.len > 0 and not rel.isAbsolute and rel != ".." and not rel.startsWith("../")
  else:
    let resolved = normalizedPath(resolvePath(cfg, manifestPath))
    if cfg.root.len > 0:
      let root = normalizedPath(cfg.root)
      resolved == root or resolved.startsWith(root & "/")
    elif ".." in manifestPath.split('/'):
      # No root bounds the result, so nothing short of the raw components can
      # tell a deliberate absolute path from one that climbs out of it.
      false
    elif manifestPath.startsWith("~/"):
      let home = normalizedPath(getHomeDir()).strip(leading = false, trailing = true, chars = {'/'})
      resolved.startsWith(home & "/")
    else:
      true  # absolute paths: user explicitly provided, their responsibility

proc vaultDir*(repo: string): string =
  ## Path to the .vault directory within a repo.
  repo / ".vault"

proc realDir(path: string): string =
  ## `path`, unless a symbolic link sits there. A commit can add `a` as a
  ## link to `e`, and dropping a fragment then removes a signed record.
  if symlinkExists(path):
    nvRaise(&"FATAL: {path} is a symbolic link; it has to be a directory", 2)
  path

proc entryDir*(repo: string): string =
  realDir(vaultDir(repo) / EntryDirName)

proc appendDir*(repo: string): string =
  realDir(vaultDir(repo) / AppendDirName)

proc dirHasCipher(dir: string): bool =
  if not dirExists(dir):
    return false
  for path in recordPaths(dir):
    return true

proc hasSplitEntries*(repo: string): bool =
  dirHasCipher(entryDir(repo))

proc hasAppendEntries*(repo: string): bool =
  dirHasCipher(appendDir(repo))

proc entryFile*(repo: string, cfg: GpgConfig, id: string): string =
  entryDir(repo) / (id & cfg.blobExt)

proc findEntryFile*(repo: string, cfg: GpgConfig, id: string): string =
  let mine = entryFile(repo, cfg, id)
  if fileExists(mine):
    return mine
  let other = entryDir(repo) / (id & (if cfg.usesAge: ".gpg" else: ".age"))
  if fileExists(other):
    return other
  return ""

proc cipherIds(dir: string): HashSet[string] =
  ## Stems of ciphertext files in `dir`, including ones this identity cannot
  ## open. A wrap-subset view must not treat the rest as gone.
  result = initHashSet[string]()
  if not dirExists(dir):
    return
  for path in recordPaths(dir):
    result.incl(path.splitFile.name)

proc splitRecordIds*(repo: string): HashSet[string] =
  cipherIds(entryDir(repo))

proc appendRecordIds*(repo: string): HashSet[string] =
  cipherIds(appendDir(repo))

proc dropEntryRecord*(repo: string, cfg: GpgConfig, id: string) =
  ## Remove one split record this command just deleted. Other stems stay.
  let path = findEntryFile(repo, cfg, id)
  if path.len == 0:
    return
  removeNoted(path)
  removeNoted(path & ".sig")
  syncParentDir(path)

proc appendFile*(repo: string, cfg: GpgConfig, id: string): string =
  appendDir(repo) / (id & cfg.blobExt)

proc findAppendFile*(repo: string, cfg: GpgConfig, id: string): string =
  let mine = appendFile(repo, cfg, id)
  if fileExists(mine):
    return mine
  let other = appendDir(repo) / (id & (if cfg.usesAge: ".gpg" else: ".age"))
  if fileExists(other):
    return other
  return ""

proc dropAppendRecord*(repo: string, cfg: GpgConfig, id: string) =
  ## Remove one public-key fragment. A signed `e/` record has replaced it,
  ## or the entry itself is gone.
  let path = findAppendFile(repo, cfg, id)
  if path.len == 0:
    return
  removeNoted(path)
  removeNoted(path & ".sig")
  syncParentDir(path)

proc sealKey*(cfg: GpgConfig): string =
  ## Fingerprint of everything that decides what a vault is encrypted to.
  ##
  ## `seal` may only skip a file whose plaintext is unchanged; that is sound
  ## for content, and wrong the moment the recipient, backend or signer moves,
  ## because then an unchanged file still owes a fresh record, or a fresh
  ## payload where that names the recipient itself. The stub records this key,
  ## and it speaks for each entry whose record does not state its own
  ## `wrapKey`.
  ##
  ## The recipient and the identity count as `.vault/config` has them, so a
  ## machine that overrides their spelling does not look like a new recipient.
  let backend = if cfg.backend.len > 0: cfg.backend else: "gpg"
  let identity = if cfg.configuredIdentity.len > 0: cfg.configuredIdentity
                 else: cfg.identity
  sha256sumBytes(
    backend & "\n" & settledRecipient(cfg) & "\n" & identity & "\n" &
    cfg.effectiveSigner & "\n" & cfg.signKey & "\n" & cfg.allowedSigners & "\n" &
    cfg.signerIdentity & "\n" & cfg.wraps.join("\n"))

proc wrapKey*(cfg: GpgConfig, path: string): string =
  ## Fingerprint of what the record of `path` is sealed to: the recipients the
  ## wrap rules give that one path, the backend, and the key that signs.
  ## `sealKey` moves with every rule; this moves only for the entries a change
  ## concerns. What only verifies a signature (`allowed_signers`,
  ## `signer_identity`) is no part of a record, so it is not in here.
  let backend = if cfg.backend.len > 0: cfg.backend else: "gpg"
  let settled = settledRecipient(cfg)
  let group = groupId(recipientsFor(cfg, path).mapIt(
    if it == cfg.recipient: settled else: it))
  sha256sumBytes(backend & "\n" & group & "\n" & cfg.effectiveSigner & "\n" &
                 cfg.signKey)[0 ..< 16]

type EntryPlain = tuple[ok: bool, entry: VaultEntry, dek, wrap: string]

proc parseEntryPlain(plain: string): EntryPlain =
  ## The entry line of a record or a fragment, and the settings it was sealed
  ## under. An id that is not one leaves the record unread: the id becomes a
  ## file name, and `../x` would name a file outside the vault.
  for line in plain.splitLines:
    # A pre-v6 entry has no data key, so its record ends in a tab.
    let stripped = line.strip(chars = Whitespace - {'\t'})
    if stripped.startsWith(WrapHeader & " "):
      result.wrap = stripped[WrapHeader.len .. ^1].strip()
      continue
    if stripped.len == 0 or stripped.startsWith("#"):
      continue
    let parts = stripped.split('\t')
    if parts.len < 5:
      continue
    if not isId(parts[0]):
      return
    let kind = if parts[3] == "dir": ekDir else: ekFile
    result.entry = (parts[0], parts[1], parts[2], kind, parts[4])
    result.dek = if parts.len > 5: parts[5] else: ""
    result.ok = true
    return

proc loadSplitEntries*(repo: string, cfg: GpgConfig,
                       verifySig = false,
                       checkPresent = false): tuple[entries: seq[VaultEntry],
                                                    deks: DekTable,
                                                    wraps: Table[string, string],
                                                    unread, unparsed: int,
                                                    misnamed: seq[tuple[name, id: string]]] =
  ## Union of every per-entry record this machine can open. `unparsed` counts
  ## records that opened and verified but hold no entry line. `wraps` holds
  ## the `wrapKey` of each record that states one.
  ##
  ## A record is named after its entry. One under another name is `misnamed`
  ## and no entry: it is a copy, possibly of an old version, and its signature
  ## verifies whatever the file is called.
  let dir = entryDir(repo)
  if not dirExists(dir):
    return
  # A bad or missing signature is fatal; a record this identity cannot
  # decrypt is skippable. The first is a replaced trust root, the second is
  # "not for us".
  template sigFailure(msg: string): bool =
    (verifySig or checkPresent) and ("signature verification failed" in msg or
                                     "missing signature" in msg or
                                     "signature required" in msg)
  proc noSecretKey(msg: string): bool =
    if cfg.usesAge:
      let low = msg.toLowerAscii()
      ("no identity matched" in low) or ("no identities matched" in low)
    else:
      gpgNoSecretKey(msg)
  var paths: seq[string] = @[]
  for path in recordPaths(dir):
    paths.add(path)
  var plains = newSeq[string](paths.len)
  var errs = newSeq[string](paths.len)
  # A command loads the records several times: once verified, then again
  # from the save path with no signature asked for. Those later reads take
  # what this process already decrypted. A load that verifies never does.
  let unverified = not (verifySig or checkPresent)
  var pending: seq[int] = @[]
  for i, path in paths:
    let cached = if unverified: recalledRecord(cfg, path) else: ""
    if cached.len > 0:
      plains[i] = cached
    else:
      pending.add(i)
  if pending.len > 0:
    var batch: seq[string] = @[]
    for i in pending:
      batch.add(paths[i])
    let got = decryptManyToString(cfg, batch, verifySig, checkPresent)
    for k, i in pending:
      plains[i] = got[k].plain
      errs[i] = got[k].err
  for i, path in paths:
    let err = errs[i]
    if err.len > 0:
      if sigFailure(err):
        nvRaise(err, gpgFailureCode(err))
      if noSecretKey(err):
        result.unread.inc
        continue
      nvRaise(err, gpgFailureCode(err))
    let plain = plains[i]
    rememberRecord(cfg, path, plain)
    let parsed = parseEntryPlain(plain)
    if not parsed.ok:
      result.unparsed.inc
    elif parsed.entry.id != path.splitFile.name:
      result.misnamed.add((path.extractFilename, parsed.entry.id))
    else:
      result.entries.add(parsed.entry)
      if parsed.dek.len > 0:
        result.deks[parsed.entry.id] = parsed.dek
      if parsed.wrap.len > 0:
        result.wraps[parsed.entry.id] = parsed.wrap

proc saveEntryRecord*(repo: string, cfg: GpgConfig, e: VaultEntry, dek: string) =
  ## Write one signed encrypted record. A different id is a different path,
  ## which is why two adds merge.
  let recips = recipientsFor(cfg, e.path)
  createDir(entryDir(repo))
  let work = privateWorkDir()
  let plainPath = work / "entry.plain"
  let dest = entryFile(repo, cfg, e.id)
  var content = EntryHeader & "\n"
  if dek.len > 0:
    # Without a data key the payload names its recipients itself, and what
    # this record is sealed to says nothing about them.
    content.add(&"{WrapHeader} {wrapKey(cfg, e.path)}\n")
  content.add(&"{e.id}\t{e.path}\t{e.hash}\t{e.kind}\t{e.contentHash}\t{dek}\n")
  writePrivateFile(plainPath, content)
  let tmp = dest & ".tmp"
  var emitted: string
  try:
    emitted = encryptFileHash(cfg, recips, plainPath, tmp, sign = not cfg.usesAge)
  finally:
    discardPrivate(work)
  publishSigned(cfg, tmp, dest, emitted)
  rememberRecord(cfg, dest, content)

proc entryRecordUnchanged(repo: string, cfg: GpgConfig, e: VaultEntry,
                          dek: string): bool =
  ## The plaintext comes from what this command already decrypted when the
  ## file has not moved since; a seal loads every record and then asks this
  ## of each, and decrypting twice doubled its gpg calls.
  ## True when the on-disk record already carries this plaintext. GPG/age
  ## ciphertext is not stable, so add/seal must not rewrite that file or
  ## two machines that each add a different id clash on the shared stem.
  let path = findEntryFile(repo, cfg, e.id)
  if path.len == 0:
    return false
  try:
    let plain = recalledRecord(cfg, path)
    let parsed = parseEntryPlain(
      if plain.len > 0: plain else: decryptToString(cfg, path, false))
    parsed.ok and parsed.entry == e and parsed.dek == dek
  except CatchableError:
    false

proc saveAppendRecord*(repo: string, cfg: GpgConfig, e: VaultEntry, dek: string) =
  ## One encrypted fragment for a writer with no secret key.
  ##
  ## The combined manifest and a signed `e/` record both need a signature,
  ## and a signature needs a secret key. This file is encrypted to the same
  ## recipients as a signed record, so the path stays inside ciphertext, and
  ## it is a new path, so it does not rewrite any existing record.
  ##
  ## It is not signed. Anyone who has the recipient public keys can plant one,
  ## and can rewrite the blob-index in the same change. A bad signature on an
  ## `e/` record is still fatal. A keyed load ignores this fragment while a
  ## signature is required. `check` fails until `rotate --adopt` rewrites it
  ## as a signed `e/` record, or the fragment is removed. `seal` does not
  ## adopt it. `--digests` is the tamper signal; the blob-index only shows
  ## accidental drift.
  let recips = recipientsFor(cfg, e.path)
  createDir(appendDir(repo))
  let work = privateWorkDir()
  let plainPath = work / "entry.plain"
  let dest = appendFile(repo, cfg, e.id)
  var content = EntryHeader & "\n"
  content.add("# vault-append\n")
  content.add(&"{e.id}\t{e.path}\t{e.hash}\t{e.kind}\t{e.contentHash}\t{dek}\n")
  writePrivateFile(plainPath, content)
  let tmp = dest & ".tmp"
  try:
    encryptFileTo(cfg, recips, plainPath, tmp, sign = false)
  finally:
    discardPrivate(work)
  syncPath(tmp)
  renameReplace(tmp, dest)
  syncParentDir(dest)
  rememberRecord(cfg, dest, content)

proc appendRecordUnchanged(repo: string, cfg: GpgConfig, e: VaultEntry,
                           dek: string): bool =
  ## True when `.vault/a/<id>` already carries this plaintext. Ciphertext is
  ## not stable, so a seal that did not change the entry must not rewrite it.
  let path = findAppendFile(repo, cfg, e.id)
  if path.len == 0:
    return false
  try:
    let cached = recalledRecord(cfg, path)
    let plain = if cached.len > 0: cached
                else: decryptToString(cfg, path, false)
    if cached.len == 0:
      rememberRecord(cfg, path, plain)
    let parsed = parseEntryPlain(plain)
    parsed.ok and parsed.entry == e and parsed.dek == dek
  except CatchableError:
    false

proc loadAppendEntries(repo: string, cfg: GpgConfig): tuple[entries: seq[VaultEntry],
                                                           deks: DekTable,
                                                           unread: int] =
  ## Public-key fragments this identity can decrypt. No signature is checked:
  ## the writer did not have one. A fragment this identity cannot decrypt, or
  ## whose id is not its file name, increments `unread` and is not returned.
  ## Callers that require a signature must not treat `entries` as a signed
  ## record.
  let dir = appendDir(repo)
  if not dirExists(dir):
    return
  var paths, plains, batch: seq[string] = @[]
  for path in recordPaths(dir):
    paths.add(path)
    plains.add(recalledRecord(cfg, path))
    if plains[^1].len == 0:
      batch.add(path)
  let got = decryptManyToString(cfg, batch)
  var next = 0
  for i, path in paths:
    if plains[i].len == 0:
      plains[i] = got[next].plain
      let failed = got[next].err.len > 0
      inc next
      if failed:
        result.unread.inc
        continue
      rememberRecord(cfg, path, plains[i])
    let parsed = parseEntryPlain(plains[i])
    if not parsed.ok or parsed.entry.id != path.splitFile.name:
      result.unread.inc
      continue
    result.entries.add(parsed.entry)
    if parsed.dek.len > 0:
      result.deks[parsed.entry.id] = parsed.dek

proc staleWraps*(cfg: GpgConfig, entries: seq[VaultEntry],
                 wraps: Table[string, string], moved: bool): HashSet[string] =
  ## The ids whose record names other recipients or another signer than the
  ## configuration does now. A record says what it was sealed under; one that
  ## an older version wrote does not, and goes by `moved`: whether the
  ## settings of the vault as a whole have changed.
  for e in entries:
    let stale = if e.id in wraps: wraps[e.id] != wrapKey(cfg, e.path)
                else: moved
    if stale:
      result.incl(e.id)

proc saveSplitEntries*(repo: string, cfg: GpgConfig, entries: seq[VaultEntry],
                       deks: DekTable,
                       rewrap = initHashSet[string]()) =
  ## Write the records this identity can open. Unchanged stems stay as
  ## they are on disk so a sibling add is a new path, not a rewrite.
  ## The ids in `rewrap` are written although their fields match: a record
  ## names its recipients and its signer in the ciphertext, not in the fields.
  ## Unread stems stay; `dropEntryRecord` is the only remover.
  ##
  ## Unsigned fragments are not in `entries` unless the caller adopted them.
  ## One that is, and is in `rewrap`, becomes a signed `e/` record and the
  ## fragment goes. `seal` does not pass unadopted fragments in, so an
  ## unchanged fragment stays unsigned.
  createDir(entryDir(repo))
  for e in entries:
    let dek = deks.getOrDefault(e.id)
    if e.id notin rewrap:
      if entryRecordUnchanged(repo, cfg, e, dek):
        dropAppendRecord(repo, cfg, e.id)
        continue
      if appendRecordUnchanged(repo, cfg, e, dek):
        continue
    saveEntryRecord(repo, cfg, e, dek)
    if findAppendFile(repo, cfg, e.id).len > 0:
      # The signed record takes the payload over from the fragment, so the
      # vault log has to name the payload from here on.
      noteWritten(findBlob(repo, cfg, e.id))
      dropAppendRecord(repo, cfg, e.id)
  # Do not delete stems that are missing from `entries`. That list is
  # only what this identity could open; unread wrap-private records
  # stay until dropEntryRecord names them.

type ManifestMeta* = object
  entries*: seq[VaultEntry]
  sealKey*: string       ## what the vault was last sealed under, "" when unknown
  envelope*: bool        ## payloads sit under their own data keys
  partial*: bool         ## the seal key may not speak for every record
  stubUnread*: bool      ## no secret key here opens the combined manifest
  unopened*: int         ## records no secret key here opens
  unparsed*: int         ## records and rows that open and hold no entry
  misnamed*: seq[tuple[name, id: string]]
    ## record files that hold the entry `id` under another name
  deks*: DekTable        ## from the records, never from a key file
  wraps*: Table[string, string]    ## `wrapKey` of each record that states one
  rows*: bool            ## the combined manifest still lists entries
  unmoved*: int          ## rows among `entries`: they have no record yet
  adopted*: seq[AppendSkip]        ## fragments this load took in
  skippedAppends*: seq[AppendSkip] ## fragments it did not

type Combined = object
  sealKey: string
  envelope, partial: bool
  rows: seq[VaultEntry]
  unparsed: int

proc parseCombined(plain: string): Combined =
  ## The combined manifest. Since v7 it is a stub that holds header lines and
  ## no rows.
  for line in plain.splitLines:
    let stripped = line.strip()
    if stripped.startsWith(SealKeyHeader):
      result.sealKey = stripped[SealKeyHeader.len .. ^1].strip()
      continue
    if stripped.startsWith(EnvelopeHeader):
      result.envelope = true
      continue
    if stripped.startsWith(PartialHeader):
      result.partial = true
      continue
    if stripped.len == 0 or stripped.startsWith("#"):
      continue
    let parts = stripped.split('\t')
    if parts.len < 2:
      result.unparsed.inc
      continue
    # v1: id, path. v2 adds the blob hash, v3 the kind, v4 the content hash.
    result.rows.add((parts[0], parts[1],
                     if parts.len > 2: parts[2] else: "",
                     if parts.len > 3 and parts[3] == "dir": ekDir else: ekFile,
                     if parts.len > 4: parts[4] else: ""))

proc loadManifestMeta*(repo: string, verifySig = false,
                       cfg = GpgConfig(),
                       checkPresent = false,
                       adoptUnsigned = false): ManifestMeta =
  ## Decrypt and parse the vault manifest, with the seal key it was written
  ## under (empty for v4 and earlier, which did not record one).
  ## Returns no entries if no manifest exists. Supports v1 to v5 (v4 adds
  ## plaintext contentHash for fast `status`; v5 adds the `# vault-seal-key`
  ## header) and the per-entry records of v7.
  ##
  ## Moving a combined manifest to records writes one record per entry, and
  ## can stop in between. A row that has no record and whose payload is on
  ## disk is therefore an entry too; the next write gives it its record.
  ## `rm` takes the payload away, so a row an older version left behind for a
  ## removed entry does not come back.
  ##
  ## `cfg` is optional so the many call sites that only read a gpg vault stay
  ## unchanged. `findManifest` still refuses to report a vault sealed by the
  ## other backend as empty, so omitting it fails loudly rather than quietly.
  ##
  ## `checkPresent` is `--allow-unsigned`: with `verifySig` off, a signature
  ## that is present must still verify and come from a configured signer.
  ##
  ## `adoptUnsigned` merges an unsigned `.vault/a/` fragment into the result
  ## so `rotate --adopt` can rewrite it as a signed record. Without it, and
  ## while `verifySig` is set, those fragments are listed in `skippedAppends`
  ## and are not entries. A duplicate id or path is always a skip: the signed
  ## entry wins.
  let split = hasSplitEntries(repo)
  let sealed = split or hasAppendEntries(repo)
  let enc = findManifest(repo, cfg)
  if publicKeyOnly(cfg) and (sealed or enc.len > 0):
    nvRaise("FATAL: no secret key; cannot read sealed entries.\n" &
            "  A public-key writer can add and seal new entries, and check " &
            "without a key.", 3)
  if split:
    let got = loadSplitEntries(repo, cfg, verifySig, checkPresent)
    result.entries = got.entries
    result.unopened = got.unread
    result.unparsed = got.unparsed
    result.misnamed = got.misnamed
    result.deks = got.deks
    result.wraps = got.wraps
  if enc.len > 0:
    # Like the records: a load that verifies always decrypts, and one that
    # does not takes what this process read before from the same file.
    var plain = if verifySig or checkPresent: "" else: recalledRecord(cfg, enc)
    if plain.len == 0:
      try:
        plain = verifyAndDecryptToString(cfg, enc, verifySig, checkPresent)
        rememberRecord(cfg, enc, plain)
      except CatchableError as err:
        # A machine that is only a wrap recipient cannot open the stub, and
        # its records say all it needs.
        let msg = err.msg.toLowerAscii()
        if not sealed or "signature verification failed" in msg or
           "missing signature" in msg or "signature required" in msg:
          raise
        result.stubUnread = true
    let combined = parseCombined(plain)
    result.sealKey = combined.sealKey
    result.envelope = combined.envelope
    result.partial = combined.partial
    result.rows = combined.rows.len > 0
    if split:
      let recorded = splitRecordIds(repo)
      for row in combined.rows:
        if row.id notin recorded and payloadOnDisk(repo, row.id):
          result.entries.add(row)
          result.unmoved.inc
    else:
      result.entries = combined.rows
      result.unparsed = combined.unparsed
  if not sealed:
    return
  result.envelope = true
  var seen = initHashSet[string]()
  var seenPaths = initHashSet[string]()
  proc spelled(path: string): string =
    ## One spelling per file, so `/x/./y` does not pass for a second path.
    normalizedPath(absolutePath(resolvePath(cfg, path)))
  for e in result.entries:
    seen.incl(e.id)
    seenPaths.incl(spelled(e.path))
  # Signed records win. An append fragment is unsigned, so a load that
  # requires a signature does not trust it unless this call is adopting.
  let appended = loadAppendEntries(repo, cfg)
  for e in appended.entries:
    let path = shown(e.path)
    if e.id in seen or spelled(e.path) in seenPaths:
      let why = if e.id in seen: "signed id" else: "signed path " & path
      result.skippedAppends.add((e.id, e.path,
        &"unsigned append fragment {e.id} duplicates {why}; signed entry kept"))
      continue
    if verifySig and not adoptUnsigned:
      result.skippedAppends.add((e.id, e.path,
        &"unsigned append fragment {e.id} for {path} is not signed and was not adopted"))
      continue
    result.entries.add(e)
    result.adopted.add((e.id, e.path, ""))
    seen.incl(e.id)
    seenPaths.incl(spelled(e.path))
    if e.id in appended.deks:
      result.deks[e.id] = appended.deks[e.id]
  if (verifySig or adoptUnsigned) and appended.unread > 0:
    result.skippedAppends.add(("", "",
      &"{appended.unread} unsigned append fragment(s) could not be opened"))

proc loadManifest*(repo: string, verifySig = false,
                   cfg = GpgConfig(), checkPresent = false): seq[VaultEntry] =
  ## Entries only; see [loadManifestMeta] when the seal key matters.
  loadManifestMeta(repo, verifySig, cfg, checkPresent).entries

proc sealedBefore*(repo: string, cfg: GpgConfig, id, digest: string,
                   verifySig = false, checkPresent = false): bool =
  ## Whether a commit of the vault records `digest` as the plaintext of entry
  ## `id`. A file that says this is a copy from an earlier seal, and git still
  ## has its payload.
  ##
  ## The record of the entry is asked, or the combined manifest where the vault
  ## has no records. `--full-history` keeps the commits of a merged branch whose
  ## version was not taken. A version that does not open or verify here counts
  ## for nothing, and a vault without commits answers no.
  let split = hasSplitEntries(repo)
  let current = if split: findEntryFile(repo, cfg, id)
                else: findManifest(repo, cfg)
  if current.len == 0:
    return false
  let name = "./" & relativePath(current, repo, '/')
  let log = gitCapture(repo, @["rev-list", "--full-history", "HEAD", "--", name],
                       there = true)
  if log.code != 0:
    return false
  let work = privateWorkDir()
  defer: discardPrivate(work)

  proc fetch(commit, suffix, dest: string): bool =
    let blob = gitCapture(repo, @["cat-file", "blob", commit & ":" & name & suffix],
                          there = true)
    result = blob.code == 0
    if result:
      writePrivateFile(dest & suffix, blob.outp)

  proc names(plain: string): bool =
    if split:
      let got = parseEntryPlain(plain)
      return got.ok and got.entry.id == id and got.entry.contentHash == digest
    parseCombined(plain).rows.anyIt(it.id == id and it.contentHash == digest)

  let commits = log.outp.splitWhitespace
  let step = if split: gpgParallelism() else: 1
  for first in countup(0, commits.high, step):
    var copies: seq[string] = @[]
    for k in first .. min(first + step - 1, commits.high):
      let copy = work / ("former-" & $k & current.splitFile.ext)
      # The commit that removed the file has no version of it.
      if fetch(commits[k], "", copy):
        if cfg.effectiveSigner == "ssh":
          discard fetch(commits[k], ".sig", copy)
        copies.add(copy)
    var plains: seq[string] = @[]
    if split:
      for got in decryptManyToString(cfg, copies, verifySig, checkPresent):
        if got.err.len == 0:
          plains.add(got.plain)
    else:
      # A combined manifest may be larger than one record is allowed to be.
      for copy in copies:
        try:
          plains.add(verifyAndDecryptToString(cfg, copy, verifySig, checkPresent))
        except CatchableError:
          discard
    for plain in plains.mitems:
      result = result or names(plain)
      burnString(plain)
    if result:
      return

proc saveManifest*(repo: string, entries: seq[VaultEntry], cfg: GpgConfig,
                   sealKey = "", envelope = false,
                   knownDeks: DekTable = initTable[string, string](),
                   haveDeks = false, splitEntries = true,
                   rewrap = initHashSet[string](), restub = false,
                   partial = false,
                   changed = none(seq[string])) =
  ## Serialize entries (v4: blob hash, kind, plaintext content hash) and encrypt.
  ## A non-empty `sealKey` records what the blobs are encrypted to (v5), which
  ## is what lets a later `seal` skip unchanged files without going stale
  ## across a recipient change.
  ##
  ## `rewrap` names the records to write although their fields match, see
  ## `saveSplitEntries`. `restub` writes the combined stub again although it
  ## says the same: it carries a signature and recipients of its own, and one
  ## by a key that is about to leave the config would stop every later load.
  ## `partial` goes into the stub: `sealKey` may not speak for a record this
  ## machine could not open.
  ##
  ## With `changed` only the records of those ids are written, as long as
  ## every entry has a record. Two machines that each add a file must not both
  ## write the record of a third entry, whatever this one thinks of it.
  ensureVaultDir(repo)
  let encPath = manifestPath(repo, cfg)
  var content = "# vault-manifest-v" & (if sealKey.len > 0: "5" else: "4") & "\n"
  if sealKey.len > 0:
    content.add(&"{SealKeyHeader} {sealKey}\n")
  if envelope:
    content.add(&"{EnvelopeHeader} 1\n")
  if partial:
    content.add(&"{PartialHeader} 1\n")
  if envelope and splitEntries:
    # Split records are the mergeable trust root. The combined file is a
    # stub: seal-key plus envelope mark, no rows. Rewriting it on every add
    # would recreate the last-writer-wins hole, so the stub is only written
    # when it is missing, still has rows, or the seal key changed. The records
    # are down by then, so a stop in between loses no row. A stub that no
    # key here opens stays: what it says cannot be carried over.
    let existing = loadManifestMeta(repo, cfg = cfg)
    let deks = if haveDeks: knownDeks else: loadDeks(repo, cfg)
    let fewer = changed.isSome and hasSplitEntries(repo) and existing.unmoved == 0
    saveSplitEntries(repo, cfg,
      if fewer: entries.filterIt(it.id in changed.get) else: entries, deks, rewrap)
    let current = findManifest(repo, cfg).len > 0 and existing.envelope and
      existing.sealKey == sealKey and existing.partial == partial and
      not existing.rows
    if existing.stubUnread or (current and not restub):
      return
    # Fall through and write a rowless stub so old readers see an explicit
    # empty combined manifest rather than a missing one.
  for e in entries:
    if envelope and splitEntries:
      break
    content.add(&"{e.id}\t{e.path}\t{e.hash}\t{e.kind}\t{e.contentHash}\n")
  let work = privateWorkDir()
  let plainPath = work / "manifest.plain"
  writePrivateFile(plainPath, content)
  # Encrypt beside the real manifest and rename over it. Writing encPath in
  # place leaves a window where it is half a file, and a reader that lands in
  # that window sees the trust root for every blob truncated. Rename within one
  # directory is atomic, so a reader sees either the old manifest or the new.
  let tmpEnc = encPath & ".tmp"
  var emitted: string
  try:
    emitted = encryptFileHash(cfg, @[cfg.recipient], plainPath, tmpEnc,
                              sign = not cfg.usesAge)
  finally:
    discardPrivate(work)
  # Durability, which rename alone does not give: flush the bytes before the
  # rename that points at them, and the directory entry after, or a crash can
  # leave the trust root present and empty. See `syncPath`.
  # The manifest is the trust root: its hashes are what vouch for every blob,
  # so it is the one thing that has to be signed when the backend cannot.
  publishSigned(cfg, tmpEnc, encPath, emitted)

proc saveManifestKeep*(repo: string, entries: seq[VaultEntry], cfg: GpgConfig,
                       envelope = false,
                       knownDeks: DekTable = initTable[string, string](),
                       haveDeks = false,
                       changed = none(seq[string])) =
  ## Rewrite the entry list and keep the seal key and the envelope mark, or
  ## the next seal would take the settings for changed. `changed` holds the
  ## ids the command touched, see `saveManifest`.
  ##
  ## `knownDeks` with `haveDeks` hands over the data keys the caller holds,
  ## the key of a payload it has just written among them. Without it the keys
  ## are read back from the vault, which finds a new one only if something
  ## else stored it first.
  ##
  ## The first entry of a vault records the seal key at once: every record
  ## there is then sealed under it.
  let first = findManifest(repo, cfg).len == 0 and
    not hasSplitEntries(repo) and not hasAppendEntries(repo)
  let meta = loadManifestMeta(repo, cfg = cfg)
  let key = if first: sealKey(cfg) else: meta.sealKey
  saveManifest(repo, entries, cfg, key, meta.envelope or envelope,
               knownDeks = knownDeks, haveDeks = haveDeks,
               partial = meta.partial, changed = changed)

proc blobIndexPath(repo: string): string =
  vaultDir(repo) / BlobIndexName

proc blobIndexExists*(repo: string): bool =
  fileExists(blobIndexPath(repo))

proc isSha256*(s: string): bool =
  ## Lower-case hex, as every hash in a vault is written.
  s.len == 64 and s.allIt(it in {'0'..'9', 'a'..'f'})

proc readBlobIndex*(repo: string): Table[string, string] =
  ## Payload id to ciphertext sha256. No paths. Empty when the file is absent.
  ##
  ## The file is plain text in a repository others push to, and every write
  ## carries its rows over. Only what `writeBlobIndex` writes is taken, and
  ## nothing through a symbolic link: it could name any file of this user.
  let path = blobIndexPath(repo)
  if symlinkExists(path) or not fileExists(path):
    return
  for line in lines(path):
    let row = line.strip().split(' ')
    if row.len == 2 and isId(row[0]) and isSha256(row[1]):
      result[row[0]] = row[1]

proc writeBlobIndex(repo: string, rows: Table[string, string]) =
  ensureVaultDir(repo)
  var ids: seq[string] = @[]
  for id in rows.keys:
    ids.add(id)
  ids.sort()
  var content = BlobIndexHeader & "\n"
  for id in ids:
    content.add(id & " " & rows[id] & "\n")
  writeAtomic(blobIndexPath(repo), content)

proc logReplacesIndex(repo: string): bool =
  ## A vault with a signed log (`vaultlog`) records every ciphertext hash
  ## there, one appended line per change. The blob-index would say the same
  ## unsigned and be written whole each time.
  dirExists(vaultDir(repo) / "log")

proc noteBlob*(repo, id, hash: string) =
  ## Record one payload hash and leave every other id alone. A writer who
  ## cannot read those entries must not drop their lines.
  if id.len == 0 or hash.len == 0 or logReplacesIndex(repo):
    return
  var rows = readBlobIndex(repo)
  if rows.getOrDefault(id) == hash:
    return
  rows[id] = hash
  writeBlobIndex(repo, rows)

proc forgetBlob*(repo, id: string) =
  if logReplacesIndex(repo):
    return
  var rows = readBlobIndex(repo)
  if id notin rows:
    return
  rows.del(id)
  writeBlobIndex(repo, rows)

proc payloadFiles*(repo: string): Table[string, string] =
  ## Id to path of the top-level `.vault/<16 hex>.gpg` files. Key files are
  ## `keys.<id>.gpg` and are not payloads.
  let dir = vaultDir(repo)
  if not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    let ext = if name.endsWith(".gpg"): ".gpg"
              elif name.endsWith(".age"): ".age"
              else: ""
    if ext.len == 0:
      continue
    let stem = name[0 ..< name.len - ext.len]
    if isId(stem):
      result[stem] = path

proc payloadBlobHashes*(repo: string): Table[string, string] =
  ## Id to SHA-256 of the `payloadFiles`.
  for id, path in payloadFiles(repo):
    result[id] = vaultDigest(path)

proc readDigestFile*(path: string): Table[string, string] =
  if not fileExists(path):
    return
  for line in lines(path):
    let s = line.strip()
    if s.len == 0 or s.startsWith("#"):
      continue
    let sp = s.rfind(' ')
    if sp <= 0:
      continue
    result[s[0 ..< sp]] = s[sp + 1 .. ^1]

proc writeDigestFile*(path: string, rows: seq[(string, string)]) =
  ## Snapshot of ciphertext hashes. This is what is on disk, not a claim
  ## that it matches a previous snapshot.
  var content = DigestHeader & "\n"
  for (rel, hash) in rows:
    content.add(rel & " " & hash & "\n")
  writeUserFile(path, content)

proc vaultCipherDigests*(repo: string): seq[(string, string)] =
  ## Every file under `.vault/` except plaintext `config` and temp files.
  ## Relative paths only: an entry's name is not in this list.
  let dir = vaultDir(repo)
  if not dirExists(dir):
    return
  for path in walkDirRec(dir, yieldFilter = {pcFile}):
    let rel = relativePath(path, dir, '/')
    if rel == "config" or rel.endsWith(".tmp"):
      continue
    result.add((rel, vaultDigest(path)))
  result.sort(proc (a, b: (string, string)): int = cmp(a[0], b[0]))
