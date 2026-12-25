## Vault manifest operations: entry types, load/save, ID generation.

import std/[os, strutils, strformat, sysrand, tables, sets, algorithm]
import ./gpg
import ./crypto
import ./dek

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
const BlobIndexName* = "blob-index"
const BlobIndexHeader* = "# nimvault-blob-index-v1"
const DigestHeader* = "# nimvault-digests-v1"

proc genId*(): string =
  ## 16-char random hex via cryptographic randomness.
  var buf: array[8, byte]
  doAssert urandom(buf)
  for b in buf:
    result.add(b.toHex(2).toLowerAscii())

proc expandHome*(p: string): string =
  ## Expand ~ to $HOME in path strings.
  if p.startsWith("~/"):
    result = getHomeDir() / p[2..^1]
  else:
    result = p

proc resolvePath*(cfg: GpgConfig, path: string): string =
  ## Resolve a manifest path to an absolute filesystem path.
  ## When cfg.root is set, paths are relative to root.
  ## Otherwise, ~/... paths are expanded via expandHome.
  if cfg.root.len > 0:
    cfg.root / path
  else:
    expandHome(path)

proc storePath*(cfg: GpgConfig, absPath: string, repo: string): string =
  ## Convert an absolute path to the stored manifest format.
  ## When cfg.root is set, stores relative to root.
  ## Otherwise, stores with ~/ prefix if under HOME.
  if cfg.root.len > 0:
    relativePath(absPath, cfg.root)
  elif absPath.startsWith(getHomeDir()):
    "~/" & relativePath(absPath, getHomeDir())
  else:
    absPath

proc isPathSafe*(cfg: GpgConfig, manifestPath: string): bool =
  ## Validate that a manifest path resolves within expected boundaries.
  ## Returns false for directory traversal attempts (e.g. ../../etc/passwd).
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

proc entryDir*(repo: string): string =
  vaultDir(repo) / EntryDirName

proc appendDir*(repo: string): string =
  vaultDir(repo) / AppendDirName

proc dirHasCipher(dir: string): bool =
  if not dirExists(dir):
    return false
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if name.endsWith(".gpg") or name.endsWith(".age"):
      return true
  false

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
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if name.endsWith(".sig"):
      continue
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    result.incl(name.rsplit('.', maxsplit = 1)[0])

proc splitRecordIds*(repo: string): HashSet[string] =
  cipherIds(entryDir(repo))

proc appendRecordIds*(repo: string): HashSet[string] =
  cipherIds(appendDir(repo))

proc dropEntryRecord*(repo: string, cfg: GpgConfig, id: string) =
  ## Remove one split record this command just deleted. Other stems stay.
  let path = findEntryFile(repo, cfg, id)
  if path.len == 0:
    return
  removeFile(path)
  let sig = path & ".sig"
  if fileExists(sig):
    removeFile(sig)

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
  removeFile(path)
  let sig = path & ".sig"
  if fileExists(sig):
    removeFile(sig)

proc sealKey*(cfg: GpgConfig): string =
  ## Fingerprint of everything that decides what a blob is encrypted to.
  ##
  ## `seal` may only skip a file whose plaintext is unchanged; that is sound
  ## for content, and wrong the moment the recipient, backend or signer moves,
  ## because then unchanged plaintext still owes a fresh blob under the new
  ## key. Recording this alongside the entries turns a key rotation into a
  ## full re-seal instead of a vault half-sealed to a key that is gone.
  let backend = if cfg.backend.len > 0: cfg.backend else: "gpg"
  sha256sumBytes(
    backend & "\n" & cfg.recipient & "\n" & cfg.identity & "\n" &
    cfg.effectiveSigner & "\n" & cfg.signKey & "\n" & cfg.allowedSigners & "\n" &
    cfg.signerIdentity & "\n" & cfg.wraps.join("\n"))

proc parseEntryPlain(plain: string): tuple[ok: bool, entry: VaultEntry, dek: string] =
  var got = false
  for line in plain.splitLines:
    # A pre-v6 entry has no data key, so its record ends in a tab.
    let stripped = line.strip(chars = Whitespace - {'\t'})
    if stripped.len == 0 or stripped.startsWith("#"):
      continue
    let parts = stripped.split('\t')
    if parts.len < 5:
      continue
    let kind = if parts[3] == "dir": ekDir else: ekFile
    result.entry = (parts[0], parts[1], parts[2], kind, parts[4])
    result.dek = if parts.len > 5: parts[5] else: ""
    result.ok = true
    got = true
    break
  if not got:
    result.ok = false

proc loadSplitEntries*(repo: string, cfg: GpgConfig,
                       verifySig = false,
                       checkPresent = false): tuple[entries: seq[VaultEntry],
                                                    deks: DekTable,
                                                    unread, unparsed: int] =
  ## Union of every per-entry record this machine can open. `unparsed` counts
  ## records that opened and verified but hold no entry line.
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
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    if name.endsWith(".sig"):
      continue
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
  if pending.len > 0 and not cfg.usesAge and cfg.effectiveSigner == "gpg":
    # The signature is inside the ciphertext, so one gpg reads each record
    # once and there is no detached file to keep in step with it. The
    # allowed signers are resolved once for the batch, and the records are
    # decrypted `gpgParallelism()` at a time.
    var batch: seq[string] = @[]
    for i in pending:
      batch.add(paths[i])
    let got = decryptManyToString(cfg, batch, verifySig, checkPresent)
    for k, i in pending:
      plains[i] = got[k].plain
      errs[i] = got[k].err
  else:
    for i in pending:
      let path = paths[i]
      let work = privateWorkDir()
      let snap = work / ("record" &
        (if path.endsWith(".age"): ".age" else: ".gpg"))
      try:
        writeFile(snap, readFile(path))
        let sig = path & ".sig"
        if fileExists(sig):
          writeFile(snap & ".sig", readFile(sig))
        plains[i] = verifyAndDecryptToString(cfg, snap, verifySig, checkPresent)
      except CatchableError as problem:
        errs[i] = problem.msg
      finally:
        discardPrivate(work)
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
    if parsed.ok:
      result.entries.add(parsed.entry)
      if parsed.dek.len > 0:
        result.deks[parsed.entry.id] = parsed.dek
    else:
      result.unparsed.inc

proc saveEntryRecord*(repo: string, cfg: GpgConfig, e: VaultEntry, dek: string) =
  ## Write one signed encrypted record. A different id is a different path,
  ## which is why two adds merge.
  let recips = recipientsFor(cfg, e.path)
  createDir(entryDir(repo))
  let work = privateWorkDir()
  let plainPath = work / "entry.plain"
  let dest = entryFile(repo, cfg, e.id)
  var content = EntryHeader & "\n"
  content.add(&"{e.id}\t{e.path}\t{e.hash}\t{e.kind}\t{e.contentHash}\t{dek}\n")
  writeFile(plainPath, content)
  setFilePermissions(plainPath, {fpUserRead, fpUserWrite})
  let tmp = dest & ".tmp"
  try:
    encryptFileTo(cfg, recips, plainPath, tmp, sign = not cfg.usesAge)
  finally:
    discardPrivate(work)
  publishSigned(cfg, tmp, dest)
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
  writeFile(plainPath, content)
  setFilePermissions(plainPath, {fpUserRead, fpUserWrite})
  let tmp = dest & ".tmp"
  try:
    encryptFileTo(cfg, recips, plainPath, tmp, sign = false)
  finally:
    discardPrivate(work)
  syncPath(tmp)
  moveFile(tmp, dest)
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
  ## the writer did not have one. A fragment this identity cannot decrypt
  ## increments `unread` and is not returned. Callers that require a signature
  ## must not treat `entries` as a signed record.
  let dir = appendDir(repo)
  if not dirExists(dir):
    return
  for kind, path in walkDir(dir):
    if kind != pcFile:
      continue
    let name = path.extractFilename
    if name.endsWith(".sig"):
      continue
    if not (name.endsWith(".gpg") or name.endsWith(".age")):
      continue
    var plain = recalledRecord(cfg, path)
    if plain.len == 0:
      try:
        plain = decryptToString(cfg, path, false)
      except CatchableError:
        result.unread.inc
        continue
      rememberRecord(cfg, path, plain)
    let parsed = parseEntryPlain(plain)
    if parsed.ok:
      result.entries.add(parsed.entry)
      if parsed.dek.len > 0:
        result.deks[parsed.entry.id] = parsed.dek

proc saveSplitEntries*(repo: string, cfg: GpgConfig, entries: seq[VaultEntry],
                       deks: DekTable, force = false) =
  ## Write the records this identity can open. Unchanged stems stay as
  ## they are on disk so a sibling add is a new path, not a rewrite.
  ## `force` is for rotate, which must rewrap even when the fields match.
  ## Unread stems stay; `dropEntryRecord` is the only remover.
  ##
  ## Unsigned fragments are not in `entries` unless the caller adopted them.
  ## `force` (rotate --adopt, or a rewrap) rewrites every listed entry as a
  ## signed `e/` record and deletes the fragment. `seal` does not pass
  ## unadopted fragments in, so an unchanged fragment stays unsigned.
  createDir(entryDir(repo))
  for e in entries:
    let dek = deks.getOrDefault(e.id)
    if not force and entryRecordUnchanged(repo, cfg, e, dek):
      dropAppendRecord(repo, cfg, e.id)
      continue
    if not force and appendRecordUnchanged(repo, cfg, e, dek):
      continue
    saveEntryRecord(repo, cfg, e, dek)
    dropAppendRecord(repo, cfg, e.id)
  # Do not delete stems that are missing from `entries`. That list is
  # only what this identity could open; unread wrap-private records
  # stay until dropEntryRecord names them.

proc loadManifestMeta*(repo: string, verifySig = false,
                       cfg = GpgConfig(),
                       checkPresent = false,
                       adoptUnsigned = false): tuple[entries: seq[VaultEntry],
                                                    sealKey: string,
                                                    envelope: bool,
                                                    unopened, unparsed: int,
                                                    deks: DekTable,
                                                    skippedAppends: seq[AppendSkip]] =
  ## Decrypt and parse the vault manifest, with the seal key it was written
  ## under (empty for v4 and earlier, which did not record one).
  ## Returns empty seq if no manifest exists. `unparsed` counts records and
  ## manifest lines that opened but hold no entry this binary can read.
  ## Supports v1–v5 (v4 adds plaintext contentHash for fast `status`;
  ## v5 adds the `# vault-seal-key` header).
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
  let sealed = hasSplitEntries(repo) or hasAppendEntries(repo)
  if publicKeyOnly(cfg) and (sealed or findManifest(repo, cfg).len > 0):
    nvRaise("FATAL: no secret key; cannot read sealed entries.\n" &
            "  A public-key writer can add and seal new entries, and check " &
            "without a key.", 3)
  if sealed:
    if hasSplitEntries(repo):
      let split = loadSplitEntries(repo, cfg, verifySig, checkPresent)
      result.entries = split.entries
      result.unopened = split.unread
      result.unparsed = split.unparsed
      result.deks = split.deks
    result.envelope = true
    var seen = initHashSet[string]()
    var seenPaths: seq[string] = @[]
    for e in result.entries:
      seen.incl(e.id)
      seenPaths.add(e.path)
    # Signed records win. An append fragment is unsigned, so a load that
    # requires a signature does not trust it unless this call is adopting.
    let appended = loadAppendEntries(repo, cfg)
    for e in appended.entries:
      var dupPath = false
      for p in seenPaths:
        if p == e.path or resolvePath(cfg, p) == resolvePath(cfg, e.path):
          dupPath = true
          break
      if e.id in seen or dupPath:
        let why = if e.id in seen: "signed id" else: "signed path " & e.path
        result.skippedAppends.add((e.id, e.path,
          &"unsigned append fragment {e.id} duplicates {why}; signed entry kept"))
        continue
      if verifySig and not adoptUnsigned:
        result.skippedAppends.add((e.id, e.path,
          &"unsigned append fragment {e.id} for {e.path} is not signed and was not adopted"))
        continue
      result.entries.add(e)
      seen.incl(e.id)
      seenPaths.add(e.path)
      if e.id in appended.deks:
        result.deks[e.id] = appended.deks[e.id]
    if (verifySig or adoptUnsigned) and appended.unread > 0:
      result.skippedAppends.add(("", "",
        &"{appended.unread} unsigned append fragment(s) could not be opened"))
    # Seal key still lives on the stub combined manifest when one exists.
    let encStub = findManifest(repo, cfg)
    if encStub.len > 0:
      try:
        let stub = verifyAndDecryptToString(cfg, encStub, verifySig, checkPresent)
        for line in stub.splitLines:
          let stripped = line.strip()
          if stripped.startsWith(SealKeyHeader):
            result.sealKey = stripped[SealKeyHeader.len .. ^1].strip()
          if stripped.startsWith(EnvelopeHeader):
            result.envelope = true
      except CatchableError as err:
        let msg = err.msg.toLowerAscii()
        if "signature verification failed" in msg or
           "missing signature" in msg or
           "signature required" in msg:
          raise
        discard
    return
  let enc = findManifest(repo, cfg)
  if enc.len == 0:
    return
  let plain = verifyAndDecryptToString(cfg, enc, verifySig, checkPresent)
  for line in plain.splitLines:
    let stripped = line.strip()
    if stripped.startsWith(SealKeyHeader):
      result.sealKey = stripped[SealKeyHeader.len .. ^1].strip()
      continue
    if stripped.startsWith(EnvelopeHeader):
      result.envelope = true
      continue
    if stripped.len == 0 or stripped.startsWith("#"):
      continue
    let parts = stripped.split('\t')
    if parts.len < 2:
      result.unparsed.inc
    elif parts.len == 2:
      # v1: id\tpath
      result.entries.add((parts[0], parts[1], "", ekFile, ""))
    elif parts.len == 3:
      # v2: id\tpath\thash
      result.entries.add((parts[0], parts[1], parts[2], ekFile, ""))
    elif parts.len == 4:
      # v3: id\tpath\thash\tkind
      let kind = if parts[3] == "dir": ekDir else: ekFile
      result.entries.add((parts[0], parts[1], parts[2], kind, ""))
    elif parts.len >= 5:
      # v4: id\tpath\thash\tkind\tcontentHash
      let kind = if parts[3] == "dir": ekDir else: ekFile
      result.entries.add((parts[0], parts[1], parts[2], kind, parts[4]))

proc loadManifest*(repo: string, verifySig = false,
                   cfg = GpgConfig(), checkPresent = false): seq[VaultEntry] =
  ## Entries only; see [loadManifestMeta] when the seal key matters.
  loadManifestMeta(repo, verifySig, cfg, checkPresent).entries

proc saveManifest*(repo: string, entries: seq[VaultEntry], cfg: GpgConfig,
                   sealKey = "", envelope = false,
                   knownDeks: DekTable = initTable[string, string](),
                   haveDeks = false, splitEntries = true, rewrap = false) =
  ## Serialize entries (v4: blob hash, kind, plaintext content hash) and encrypt.
  ## A non-empty `sealKey` records what the blobs are encrypted to (v5), which
  ## is what lets a later `seal` skip unchanged files without going stale
  ## across a recipient change.
  ##
  ## `rewrap` writes every split record again although its fields match. A
  ## record names its recipients and its signer in the ciphertext, not in the
  ## fields, so a change of either leaves the fields equal and still owes a
  ## new record.
  ensureVaultDir(repo)
  let work = privateWorkDir()
  let plainPath = work / "manifest.plain"
  let encPath = manifestPath(repo, cfg)
  var content = "# vault-manifest-v" & (if sealKey.len > 0: "5" else: "4") & "\n"
  if sealKey.len > 0:
    content.add(&"{SealKeyHeader} {sealKey}\n")
  if envelope:
    content.add(&"{EnvelopeHeader} 1\n")
  if envelope and splitEntries:
    # Split records are the mergeable trust root. The combined file is a
    # stub: seal-key plus envelope mark, no rows. Rewriting it on every add
    # would recreate the last-writer-wins hole, so the stub is only written
    # when it is missing or the seal key changed.
    let existing = loadManifestMeta(repo, cfg = cfg)
    let deks = if haveDeks: knownDeks else: loadDeks(repo, cfg)
    saveSplitEntries(repo, cfg, entries, deks, force = rewrap)
    if existing.sealKey == sealKey and findManifest(repo, cfg).len > 0 and
       existing.envelope:
      discardPrivate(work)
      return
    # Fall through and write a rowless stub so old readers see an explicit
    # empty combined manifest rather than a missing one.
  for e in entries:
    if envelope and splitEntries:
      break
    content.add(&"{e.id}\t{e.path}\t{e.hash}\t{e.kind}\t{e.contentHash}\n")
  writeFile(plainPath, content)
  setFilePermissions(plainPath, {fpUserRead, fpUserWrite})
  # Encrypt beside the real manifest and rename over it. Writing encPath in
  # place leaves a window where it is half a file, and a reader that lands in
  # that window sees the trust root for every blob truncated. Rename within one
  # directory is atomic, so a reader sees either the old manifest or the new.
  let tmpEnc = encPath & ".tmp"
  try:
    encryptFile(cfg, plainPath, tmpEnc)
  finally:
    discardPrivate(work)
  # Durability, which rename alone does not give: flush the bytes before the
  # rename that points at them, and the directory entry after, or a crash can
  # leave the trust root present and empty. See `syncPath`.
  # The manifest is the trust root: its hashes are what vouch for every blob,
  # so it is the one thing that has to be signed when the backend cannot.
  publishSigned(cfg, tmpEnc, encPath)

proc saveManifestKeep*(repo: string, entries: seq[VaultEntry], cfg: GpgConfig,
                       envelope = false,
                       knownDeks: DekTable = initTable[string, string](),
                       haveDeks = false) =
  ## Rewrite the entry list without dropping the seal key or the envelope
  ## mark. add/rm/mv/addDir used to call `saveManifest` with the defaults
  ## and so forced the next seal to re-encrypt every blob.
  ##
  ## `knownDeks` with `haveDeks` hands over the data keys the caller holds,
  ## the key of a payload it has just written among them. Without it the keys
  ## are read back from the vault, which finds a new one only if something
  ## else stored it first.
  let meta = loadManifestMeta(repo, cfg = cfg)
  saveManifest(repo, entries, cfg, meta.sealKey, meta.envelope or envelope,
               knownDeks = knownDeks, haveDeks = haveDeks)

proc blobIndexPath(repo: string): string =
  vaultDir(repo) / BlobIndexName

proc blobIndexExists*(repo: string): bool =
  fileExists(blobIndexPath(repo))

proc readBlobIndex*(repo: string): Table[string, string] =
  ## Payload id to ciphertext sha256. No paths. Empty when the file is absent.
  let path = blobIndexPath(repo)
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

proc writeBlobIndex(repo: string, rows: Table[string, string]) =
  ensureVaultDir(repo)
  var ids: seq[string] = @[]
  for id in rows.keys:
    ids.add(id)
  ids.sort()
  var content = BlobIndexHeader & "\n"
  for id in ids:
    content.add(id & " " & rows[id] & "\n")
  let dest = blobIndexPath(repo)
  let tmp = dest & ".tmp"
  writeFile(tmp, content)
  setFilePermissions(tmp, {fpUserRead, fpUserWrite})
  syncPath(tmp)
  moveFile(tmp, dest)
  syncParentDir(dest)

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

proc payloadBlobHashes*(repo: string): Table[string, string] =
  ## Top-level `.vault/<16 hex>.gpg` files. Key files are `keys.<id>.gpg`
  ## and are not payloads.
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
    if stem.len != 16:
      continue
    var hexOk = true
    for c in stem:
      if c notin {'0'..'9', 'a'..'f'}:
        hexOk = false
        break
    if hexOk:
      result[stem] = sha256sum(path)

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
  let tmp = path & ".tmp"
  writeFile(tmp, content)
  setFilePermissions(tmp, {fpUserRead, fpUserWrite})
  syncPath(tmp)
  moveFile(tmp, path)

proc vaultCipherDigests*(repo: string): seq[(string, string)] =
  ## Every file under `.vault/` except plaintext `config` and temp files.
  ## Relative paths only: an entry's name is not in this list.
  let dir = vaultDir(repo)
  if not dirExists(dir):
    return
  for path in walkDirRec(dir, yieldFilter = {pcFile}):
    let rel = relativePath(path, dir)
    if rel == "config" or rel.endsWith(".tmp"):
      continue
    result.add((rel, sha256sum(path)))
  result.sort(proc (a, b: (string, string)): int = cmp(a[0], b[0]))
