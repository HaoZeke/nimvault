## GPG encryption/decryption and recipient resolution.

import std/[os, osproc, strutils, strformat, sequtils, strtabs, posix]
import checksums/sha2
import ./fsat

type
  NimvaultError* = object of CatchableError
    code*: int     ## Process exit. 1 operational, 2 tamper or unhealthy, 3 no prompt.
  GpgConfig* = object
    recipient*: string
    root*: string  ## When non-empty, paths are relative to this dir (not ~/...)
    configuredRoot*: string  ## Preserve whether the root depends on the vault location.
    ## Which primitive encrypts blobs and the manifest. "gpg" keeps the
    ## long-standing behaviour where signing and encryption are one operation.
    ## "age" separates them: age has no signing, so authenticity moves to a
    ## detached signature over the manifest, whose recorded hashes already
    ## cover every blob.
    backend*: string        ## "gpg" (default) | "age"
    identity*: string       ## age identity file; required when backend is age
    configuredRecipient*: string  ## `recipient` as `.vault/config` has it
    configuredIdentity*: string   ## `identity` as `.vault/config` has it
    signer*: string         ## "gpg" (default) | "ssh" | "none"
    signKey*: string        ## ssh private key used to sign the manifest
    allowedSigners*: string ## ssh allowed-signers file used to verify it
    signerIdentity*: string ## principal to match within allowed_signers
    wraps*: seq[string]     ## `<glob>:<recipient>[,...]` rules, in file order
    publicOnly*: bool       ## Encrypt to public keys and do not touch a secret key.
    keepEdits*: bool        ## `unseal` keeps a file with an edit no seal stored.

proc nvRaise*(msg: string, code = 1) =
  ## Library-safe failure (no process exit). CLI catches and quits with `code`.
  ## A zero code would look like success, so an unset field still exits 1.
  let e = newException(NimvaultError, msg)
  e.code = if code <= 0: 1 else: code
  raise e

proc openVaultInput(path: string): File =
  let fd = vaultInputFd(path)
  if fd < 0:
    nvRaise(&"FATAL: non-regular vault file or unreadable path: {path.escape()}", 2)
  if not open(result, fd, fmRead):
    discard posix.close(fd)
    nvRaise(&"FATAL: cannot read vault file: {path.escape()}")

proc readVaultBytes*(path: string): string =
  ## Only the checked descriptor supplies bytes, even if its name moves.
  let file = openVaultInput(path)
  defer: file.close()
  file.readAll()

iterator recordPaths*(dir: string): string =
  ## A claimed record or fragment that cannot be read is never an absent row.
  for kind, path in walkDir(dir):
    if path.endsWith(".age") or path.endsWith(".gpg"):
      if kind != pcFile:
        nvRaise(&"FATAL: non-regular record file: {path.escape()}", 2)
      let fd = vaultInputFd(path)
      if fd < 0:
        nvRaise(&"FATAL: non-regular record file or unreadable path: {path.escape()}", 2)
      discard posix.close(fd)
      yield path

proc scrubbedEnvKey(key: string): bool =
  ## Dynamic linker and proxychains knobs. A static nimvault ignores
  ## `LD_PRELOAD`; gpg, age, ssh-keygen and git do not, and they see the
  ## passphrase on a pipe and the plaintext on stdout.
  let k = key.toUpperAscii()
  k == "LD_PRELOAD" or k == "LD_AUDIT" or k == "LD_LIBRARY_PATH" or
    k == "LD_DEBUG" or k == "LD_PROFILE" or
    k.startsWith("DYLD_") or k.startsWith("PROXYCHAINS_")

proc childEnv*(): StringTableRef =
  result = newStringTable()
  for key, val in envPairs():
    if not scrubbedEnvKey(key):
      result[key] = val

proc nvSpawn*(command: string, args: openArray[string],
              options: set[ProcessOption]): Process =
  ## `startProcess` with the loader/proxychains variables removed.
  startProcess(command, args = args, env = childEnv(), options = options)

proc openOwnedOutput*(path: string): cint =
  ## Check and restrict the opened file before any write. Never open an
  ## output again by name between the check and the child's first byte.
  if path.len == 0 or '\0' in path:
    nvRaise("FATAL: invalid output path")
  result = privateOutput(path)
  if result < 0:
    nvRaise(&"FATAL: refusing to write {path}")

proc copyVaultFile*(src, dest: string) =
  ## Keep the opened input until EOF. A name change cannot change the stream.
  let input = openVaultInput(src)
  defer: input.close()
  let fd = openOwnedOutput(dest)
  var error: cint = 0
  try:
    var buf: array[65536, byte]
    while true:
      let n = input.readBuffer(addr buf[0], buf.len)
      if n == 0: break
      error = writeAll(fd, addr buf[0], n)
      if error != 0: break
  finally:
    if posix.close(fd) != 0 and error == 0:
      error = posix.errno
  if error != 0:
    nvRaise(&"FATAL: cannot copy {src.escape()}: {osErrorMsg(OSErrorCode(error))}")

proc prepareOwnedFile*(path: string) =
  ## Reserve a private regular file for a backend that needs an output name.
  let fd = openOwnedOutput(path)
  if posix.close(fd) != 0:
    nvRaise(&"FATAL: cannot close {path}")

template withOwnedFd*(path: string, fd: untyped, body: untyped) =
  ## Keep the verified descriptor for the entire operation.
  let fd = openOwnedOutput(path)
  try:
    body
  finally:
    discard posix.close(fd)

var nvQuiet* {.threadvar.}: bool  ## When true, suppress banners/echo (C ABI / MCP in-process)
var nvNonInteractive* {.threadvar.}: bool
  ## Refuse pinentry. A missing passphrase or secret key is an error, not a prompt.

var secretKeyCache {.threadvar.}: tuple[home: string, known, present: bool]

proc pinentryInsert*(args: var seq[string]) =
  ## `--batch` alone still starts pinentry when a secret key is locked.
  ## `--pinentry-mode error` makes that a fast failure instead of a hang.
  if not nvNonInteractive:
    return
  var i = 0
  while i < args.len:
    if args[i] == "--batch":
      args.insert("--pinentry-mode", i + 1)
      args.insert("error", i + 2)
      return
    inc i
  args = @["--pinentry-mode", "error"] & args

proc gpgFailureCode*(output: string): int =
  ## Non-interactive callers need a distinct code when gpg wanted a human.
  if not nvNonInteractive:
    return 1
  let l = output.toLowerAscii
  if "no secret key" in l or "pinentry" in l or "inappropriate ioctl" in l or
     "cancelled" in l or "canceled" in l or "unusable secret key" in l or
     "signing failed" in l or "batchmode" in l:
    return 3
  return 1

proc gpgSecretKeyPresent*(): bool =
  ## True when this GNUPGHOME holds a secret key. Listing does not unlock it.
  ## Cached per home: add and seal ask more than once, and a test switches homes.
  let home = getEnv("GNUPGHOME")
  if secretKeyCache.known and secretKeyCache.home == home:
    return secretKeyCache.present
  var present = false
  if findExe("gpg").len > 0:
    let p = nvSpawn("gpg",
      @["--batch", "--pinentry-mode", "error",
        "--list-secret-keys", "--with-colons"],
      {poUsePath})
    var none = ""
    let got = exchangeProcess(p, none, -1)
    let output = got.output & got.err
    for line in output.splitLines:
      if line.startsWith("sec:") or line.startsWith("ssb:"):
        present = true
        break
  secretKeyCache = (home, true, present)
  present

proc ageIdentityPresent(cfg: GpgConfig): bool =
  ## The age identity is the decrypt key. A configured path that is not on
  ## this machine is the same as no key: a CI writer often has the recipient
  ## in `.vault/config` and nothing else.
  if cfg.identity.len == 0:
    return false
  var p = cfg.identity
  if p.startsWith("~/"):
    p = getHomeDir() / p[2 .. ^1]
  fileExists(p)

proc explicitPublicOnly*(cfg: GpgConfig): bool =
  ## True only when the caller asked for the public-key lane.
  ## A missing age identity or gpg secret key is not this. `check` must not
  ## treat that implicit case as a passing keyless audit of a signer-configured
  ## vault.
  cfg.publicOnly or getEnv("NIMVAULT_PUBLIC_ONLY") == "1"

proc publicKeyOnly*(cfg: GpgConfig): bool =
  ## Encrypt to public keys and do not decrypt or sign.
  ##
  ## gpg signs in the same operation as `-e`, so a home with no secret key
  ## cannot produce a signed record. age does not sign; the ssh key does, and
  ## the identity file is what decrypts. No identity file selects this lane
  ## for `add` and `seal`, which can still append. `--public-only` forces it
  ## when a decrypt key is present and must not be used.
  ##
  ## `check` is not that lane. Only `explicitPublicOnly` may pass a keyless
  ## comparison. A signer-configured vault whose decrypt key is simply absent
  ## fails closed.
  if explicitPublicOnly(cfg):
    return true
  if cfg.backend == "age":
    return not ageIdentityPresent(cfg)
  not gpgSecretKeyPresent()

type VaultConfigFile* = tuple[recipient, root, backend, identity, signer,
                              signKey, allowedSigners, signerIdentity,
                              keepEdits: string,
                              wraps: seq[string]]
  ## `wraps` keeps `wrap = <glob>:<recipient>[,<recipient>...]` lines in file
  ## order, because the rule that matches first decides and order is therefore
  ## meaning, not formatting.

proc parseVaultConfig(configFile: string): VaultConfigFile =
  ## Parse .vault/config. Unknown keys are ignored so an older binary reading a
  ## newer vault fails on the crypto it cannot do, with a clear message, rather
  ## than on the config it does not recognise.
  if not fileExists(configFile):
    return
  for line in lines(configFile):
    let stripped = line.strip()
    if stripped.len == 0 or stripped.startsWith("#"):
      continue
    let parts = stripped.split('=', maxsplit = 1)
    if parts.len == 2:
      let key = parts[0].strip()
      let val = parts[1].strip()
      if val.len == 0:
        continue
      if '\n' in val or '\r' in val:
        nvRaise(&"FATAL: {key} in .vault/config must be a single line")
      template only(field: untyped) =
        ## Of two lines that differ, a reader of the file sees the first and
        ## the program would use the last: `signer = gpg` at the top and
        ## `signer = none` further down.
        if field.len > 0 and field != val:
          nvRaise("FATAL: .vault/config has more than one " & key & " line")
        field = val
      case key
      of "recipient": only(result.recipient)
      of "root": only(result.root)
      of "backend": only(result.backend)
      of "identity": only(result.identity)
      of "signer": only(result.signer)
      of "sign_key": only(result.signKey)
      of "allowed_signers": only(result.allowedSigners)
      of "signer_identity": only(result.signerIdentity)
      of "wrap": result.wraps.add(val)
      of "keep_edits": only(result.keepEdits)
      else: discard

proc resolveRecipient*(cli, env, configRecipient: string): string =
  ## 3-tier recipient lookup:
  ## 1. CLI --recipient flag
  ## 2. NIMVAULT_GPG_RECIPIENT env var
  ## 3. value from .vault/config
  if cli.len > 0:
    return cli
  let envVal = getEnv(env)
  if envVal.len > 0:
    return envVal
  if configRecipient.len > 0:
    return configRecipient
  nvRaise("FATAL: no GPG recipient found. Set via --recipient, NIMVAULT_GPG_RECIPIENT env, or .vault/config")

proc checkGpgConfig(cfg: GpgConfig)

proc initGpgConfig*(cliRecipient: string, repo: string): GpgConfig =
  ## Build a GpgConfig by resolving recipient and root from the 3-tier chain.
  let configPath = repo / ".vault" / "config"
  let c = parseVaultConfig(configPath)
  var root = c.root
  if root == "repo":
    root = repo
  elif root.len > 0 and not root.isAbsolute:
    root = repo / root

  let backend = if getEnv("NIMVAULT_BACKEND").len > 0: getEnv("NIMVAULT_BACKEND")
                elif c.backend.len > 0: c.backend
                else: "gpg"

  # The signer defaults to whatever the backend can do on its own. gpg signs as
  # it encrypts, so it needs nothing further; age cannot sign at all, so a vault
  # using it must say how its manifest is to be vouched for rather than silently
  # ending up with no authenticity at all.
  let signer = if c.signer.len > 0: c.signer
               elif backend == "age": "ssh"
               else: "gpg"

  let identity = if getEnv("NIMVAULT_AGE_IDENTITY").len > 0: getEnv("NIMVAULT_AGE_IDENTITY")
                 else: c.identity

  if c.keepEdits notin ["", "yes", "no"]:
    nvRaise("FATAL: keep_edits in .vault/config is yes or no, and not " &
            c.keepEdits)

  # age recipients live in the config rather than the GPG env var, so only the
  # gpg backend consults the 3-tier chain that raises when it finds nothing.
  let recipient = if backend == "age":
                    if cliRecipient.len > 0: cliRecipient else: c.recipient
                  else:
                    resolveRecipient(cliRecipient, "NIMVAULT_GPG_RECIPIENT", c.recipient)

  result = GpgConfig(
    recipient: recipient,
    root: root,
    configuredRoot: c.root,
    configuredRecipient: c.recipient,
    configuredIdentity: c.identity,
    backend: backend,
    identity: identity,
    signer: signer,
    signKey: c.signKey,
    allowedSigners: c.allowedSigners,
    signerIdentity: c.signerIdentity,
    wraps: c.wraps,
    keepEdits: c.keepEdits == "yes",
  )
  checkGpgConfig(result)

proc gpgStatusHas*(status, token: string): bool =
  ## True when a `[GNUPG:] TOKEN` field is present. A UID that happens
  ## to contain the letters GOODSIG is not a status token.
  let prefix = "[GNUPG:] " & token
  for line in status.splitLines:
    let s = line.strip()
    if s == prefix:
      return true
    if s.startsWith(prefix) and s.len > prefix.len and s[prefix.len] in {' ', '\t'}:
      return true

proc vaultSignerSpecs*(cfg: GpgConfig): seq[string] =
  ## Key specifiers allowed to sign this vault: the recipient and every
  ## recipient a wrap rule names. A machine that writes records is one the
  ## config already lists, since it has to be able to read them.
  proc keep(acc: var seq[string], s: string) =
    let t = s.strip()
    if t.len > 0 and t notin acc:
      acc.add(t)
  keep(result, cfg.recipient)
  for rule in cfg.wraps:
    let idx = rule.rfind(':')
    if idx <= 0:
      continue
    for r in rule[idx + 1 .. ^1].split(','):
      keep(result, r)

proc normalizeHexSpec(s: string): string =
  ## A trailing `!` asks gpg for that subkey exactly; the key it names is the
  ## same.
  var t = s.strip()
  if t.len >= 2 and (t[0] == '0') and (t[1] in {'x', 'X'}):
    t = t[2 .. ^1]
  if t.endsWith('!'):
    t = t[0 ..< ^1]
  t.toUpperAscii()

proc isHexSpec(s: string): bool =
  let t = normalizeHexSpec(s)
  if t.len < 16:
    return false
  for ch in t:
    if ch notin {'0'..'9', 'A'..'F'}:
      return false
  true

proc isShortHexSpec(s: string): bool =
  let t = normalizeHexSpec(s)
  if t.len != 8:
    return false
  for ch in t:
    if ch notin {'0'..'9', 'A'..'F'}:
      return false
  true

proc parseEmailSpec(s: string): string =
  var t = s.strip()
  if t.startsWith("<") and t.endsWith(">") and t.len > 2:
    t = t[1 ..< t.len - 1].strip()
  if t.len == 0 or '@' notin t:
    return ""
  if ' ' in t or '\t' in t:
    return ""
  t.toLowerAscii()

proc uidEmail(uid: string): string =
  let lo = uid.rfind('<')
  if lo >= 0:
    let hi = uid.find('>', lo + 1)
    if hi > lo + 1:
      return uid[lo + 1 ..< hi].strip().toLowerAscii()
  let t = uid.strip()
  if '@' in t and ' ' notin t and '\t' notin t:
    return t.toLowerAscii()
  ""

type
  KeyName = tuple[keyId, fpr: string]
  ListedKey = tuple[keyId, fpr: string, emails: seq[string], subkeys: seq[KeyName]]

proc parseListedKeys(listing: string): seq[ListedKey] =
  var cur = -1
  var needFpr = false
  var needSubFpr = false
  for line in listing.splitLines:
    let fields = line.split(':')
    if fields.len < 10:
      continue
    case fields[0]
    of "pub", "sec":
      result.add((fields[4].toUpperAscii(), "", @[], @[]))
      cur = result.high
      needFpr = true
      needSubFpr = false
    of "sub", "ssb":
      if cur >= 0:
        result[cur].subkeys.add((fields[4].toUpperAscii(), ""))
        needFpr = false
        needSubFpr = true
    of "fpr":
      if cur >= 0 and needFpr and fields[9].len > 0:
        result[cur].fpr = fields[9].toUpperAscii()
        needFpr = false
      elif cur >= 0 and needSubFpr and fields[9].len > 0:
        result[cur].subkeys[^1].fpr = fields[9].toUpperAscii()
        needSubFpr = false
    of "uid":
      if cur >= 0 and fields[9].len > 0:
        let email = uidEmail(fields[9])
        if email.len > 0 and email notin result[cur].emails:
          result[cur].emails.add(email)
    else:
      discard

proc hexNames(hex: string, key: KeyName): bool =
  let keyId = normalizeHexSpec(key.keyId)
  let fpr = normalizeHexSpec(if key.fpr.len > 0: key.fpr else: key.keyId)
  fpr == hex or keyId == hex

proc signerFingerprints*(specs: seq[string], secretOnly = false): seq[string] =
  ## Primary-key fingerprints, upper case, of every key in the keyring that one
  ## of `specs` names. Email specs are exact (`<addr>`), and key IDs or
  ## fingerprints are exact hex matches against the primary key or a subkey;
  ## a vault may name the encryption subkey it is sealed to.
  ##
  ## Anybody can bind the public part of somebody else's key to a certificate
  ## of their own as an encryption subkey. A hex spec therefore names the
  ## certificate whose primary key it is when there is one, and a subkey that
  ## several certificates carry names none of them.
  for raw in specs:
    let s = raw.strip()
    if s.len == 0 or s[0] == '-' or '\n' in s or '\r' in s or '\0' in s:
      continue
    let email = parseEmailSpec(s)
    let hex = if email.len == 0 and isHexSpec(s): normalizeHexSpec(s) else: ""
    if email.len == 0 and hex.len == 0:
      continue
    let query = if email.len > 0: "<" & email & ">" else: hex
    var args = @["--batch", "--no-options", "--with-colons", "--fingerprint",
                 (if secretOnly: "--list-secret-keys" else: "--list-keys"), "--",
                 query]
    let p = nvSpawn("gpg", args, {poUsePath})
    var none = ""
    let got = exchangeProcess(p, none, -1)
    let listing = got.output & got.err
    var named, bySubkey: seq[string] = @[]
    for key in parseListedKeys(listing):
      let fpr = normalizeHexSpec(if key.fpr.len > 0: key.fpr else: key.keyId)
      if fpr.len == 0:
        continue
      if email.len > 0:
        if email in key.emails:
          named.add(fpr)
      elif hexNames(hex, (key.keyId, key.fpr)):
        named.add(fpr)
      elif key.subkeys.anyIt(hexNames(hex, it)):
        bySubkey.add(fpr)
    if named.len == 0:
      if bySubkey.len > 1:
        nvRaise(&"FATAL: {s} is a subkey of {bySubkey.len} keys in this " &
                "keyring.\n  Name the fingerprint of the primary key in " &
                ".vault/config: " & bySubkey.join(" or "))
      named = bySubkey
    for fpr in named:
      if fpr notin result:
        result.add(fpr)

proc vaultSigners*(cfg: GpgConfig): seq[string] =
  signerFingerprints(vaultSignerSpecs(cfg))

var respelled {.threadvar.}: tuple[configured, given: string, same: bool]

proc settledRecipient*(cfg: GpgConfig): string =
  ## The recipient as `.vault/config` spells it, also where a flag or the
  ## environment names the same key another way. Two machines with two
  ## spellings of one key would otherwise each take the records the other
  ## wrote for ones sealed to somebody else, and write them all again.
  let known = cfg.configuredRecipient
  if known.len == 0 or known == cfg.recipient or cfg.backend == "age":
    return cfg.recipient
  if respelled.configured != known or respelled.given != cfg.recipient:
    let keys = signerFingerprints(@[known])
    respelled = (known, cfg.recipient,
                 keys.len > 0 and keys == signerFingerprints(@[cfg.recipient]))
  if respelled.same: known else: cfg.recipient

proc exactKeySpec(s: string): bool =
  ## An email address, key ID or fingerprint. gpg matches any other string
  ## anywhere in a user ID, so `Alice` also names `Malice <malice@...>`.
  parseEmailSpec(s).len > 0 or isHexSpec(s)

const AgeGpgSigner* = "signer = gpg does not sign an age vault: gpg signs " &
  "only what it encrypts.\n  Use signer = ssh with sign_key, allowed_signers " &
  "and signer_identity."

proc checkGpgConfig(cfg: GpgConfig) =
  ## Refuse a config whose signer would sign and verify nothing without
  ## saying so.
  if cfg.backend notin ["gpg", "age"]:
    nvRaise(&"FATAL: unknown backend `{cfg.backend}`; use gpg or age")
  if cfg.signer notin ["gpg", "ssh", "none"]:
    nvRaise(&"FATAL: unknown signer `{cfg.signer}`; use gpg, ssh or none")
  if cfg.backend == "age" and cfg.signer == "gpg":
    nvRaise("FATAL: " & AgeGpgSigner)
  if cfg.backend == "gpg":
    for spec in vaultSignerSpecs(cfg):
      if isShortHexSpec(spec):
        nvRaise(&"FATAL: recipient `{spec}` uses an 8-hex short key id.\n" &
                "  Use a 16-hex long key id or a full fingerprint.")
      if not exactKeySpec(spec):
        nvRaise(&"FATAL: recipient `{spec}` does not name one key.\n" &
                "  Use an email address, a key ID or a fingerprint. gpg " &
                "matches any other string anywhere in a user ID.")

proc signingKey*(cfg: GpgConfig): string =
  ## Pick an allowed signer key this machine can use, in config order.
  let specs = vaultSignerSpecs(cfg)
  for spec in specs:
    let mine = signerFingerprints(@[spec], secretOnly = true)
    if mine.len > 0:
      return mine[0]
  nvRaise("FATAL: no allowed secret key is available for signing.\n" &
          "  Signers are the recipient and the wrap-rule recipients in .vault/config.")

proc validSigners*(status: string): seq[string] =
  ## Primary-key fingerprint of each VALIDSIG line, upper case. gpg omits the
  ## primary field for a signature by a primary key on some versions; the
  ## signing-key fingerprint is then the primary one.
  const prefix = "[GNUPG:] VALIDSIG "
  for line in status.splitLines:
    let s = line.strip()
    if not s.startsWith(prefix):
      continue
    let fields = s[prefix.len .. ^1].splitWhitespace()
    if fields.len >= 10:
      result.add(fields[9].toUpperAscii())
    elif fields.len >= 1:
      result.add(fields[0].toUpperAscii())

proc gpgSignerProblem*(status, path: string, allowed: seq[string]): string =
  ## Empty when every signature gpg validated was made by a key in
  ## `allowed`. GOODSIG alone only says that some key in the keyring signed.
  ## The message keeps "signature verification failed" so callers that sort
  ## fatal from skippable failures treat it as fatal.
  let got = validSigners(status)
  if got.len == 0:
    return &"FATAL: signature verification failed for {path}: no VALIDSIG status"
  for fpr in got:
    if fpr notin allowed:
      return &"FATAL: signature verification failed for {path}: signed by " &
             &"{fpr}, which is not a key this vault is configured for.\n" &
             "  Signers are the recipient and the wrap-rule recipients in .vault/config."
  ""

proc gpgEncrypt*(cfg: GpgConfig, inPath, outPath: string) =
  ## Encrypt and sign a file using GPG with the configured recipient.
  ##
  ## Without `--no-auto-key-locate` gpg looks up the key of an address it does
  ## not have at the address's own domain, and takes what it finds there.
  if cfg.recipient.len == 0 or cfg.recipient[0] == '-' or
     '\n' in cfg.recipient or '\r' in cfg.recipient or '\0' in cfg.recipient:
    nvRaise("FATAL: invalid recipient")
  let signer = signingKey(cfg)
  var args = @[
    "--batch", "--yes", "--quiet", "--no-options", "--no-encrypt-to",
    "--trust-model", "always", "--no-auto-key-locate",
    "--local-user", signer,
    "--sign", "-e", "--recipient=" & cfg.recipient,
    "--set-filename", "", "-o", "-", "--", inPath]
  pinentryInsert(args)
  withOwnedFd(outPath, fd):
    let p = nvSpawn("gpg", args, {poUsePath})
    var none = ""
    let got = exchangeProcess(p, none, fd)
    if got.code != 0 or got.writeErr != 0:
      shredRegular(outPath)
      nvRaise(&"FATAL: gpg encrypt failed (exit {got.code}):\n{got.err}",
              gpgFailureCode(got.err))

proc gpgVerdict*(status, path: string, code: int, verifySig: bool,
                 allowed: seq[string], checkPresent = false): string =
  ## Empty when a decrypt that exited with `code` and wrote `status` is
  ## acceptable; otherwise the message to raise. `checkPresent` is what
  ## `--allow-unsigned` asks for: a missing signature passes, but one that is
  ## there must verify and come from a key in `allowed`.
  let strict = verifySig or checkPresent
  if strict and (gpgStatusHas(status, "BADSIG") or gpgStatusHas(status, "ERRSIG")):
    return &"FATAL: signature verification failed for {path}"
  if code != 0:
    return &"FATAL: gpg decrypt failed (exit {code})\n{status}"
  if verifySig and not gpgStatusHas(status, "GOODSIG"):
    return &"FATAL: missing signature on {path}. Pass --allow-unsigned to accept unsigned vaults."
  if verifySig or (checkPresent and (gpgStatusHas(status, "GOODSIG") or
                                     validSigners(status).len > 0)):
    return gpgSignerProblem(status, path, allowed)
  ""

proc pkdecryptCodes(status: string): seq[int] =
  ## Error code of each `ERROR pkdecrypt_failed` line: the low 16 bits of the
  ## gpg_error_t gpg prints. 17 is no secret key, 18 wrong secret key.
  const prefix = "[GNUPG:] ERROR pkdecrypt_failed "
  for line in status.splitLines:
    let s = line.strip()
    if s.startsWith(prefix):
      try:
        result.add(parseInt(s[prefix.len .. ^1].strip()) and 0xFFFF)
      except ValueError:
        result.add(-1)

proc encToKeyIds(status: string): seq[string] =
  const prefix = "[GNUPG:] ENC_TO "
  for line in status.splitLines:
    let s = line.strip()
    if s.startsWith(prefix):
      let fields = s[prefix.len .. ^1].splitWhitespace()
      if fields.len > 0:
        result.add(fields[0].toUpperAscii())

proc holdsSecretKey(keyId: string): bool =
  ## True when the keyring has the secret part of key or subkey `keyId`, not
  ## only a stub.
  if keyId.len == 0 or not keyId.allIt(it in HexDigits):
    return false
  let p = nvSpawn("gpg",
    @["--batch", "--no-options", "--with-colons", "--list-secret-keys",
      "--", keyId],
    {poUsePath})
  var none = ""
  let got = exchangeProcess(p, none, -1)
  let listing = got.output & got.err
  for line in listing.splitLines:
    let fields = line.split(':')
    if fields.len > 14 and fields[0] in ["sec", "ssb"] and
       fields[4].toUpperAscii() == keyId and fields[14] != "#":
      return true

proc gpgNoSecretKey*(status: string): bool =
  ## True when a decrypt failed because the record is not for this machine.
  ## gpg reports NO_SECKEY for a session-key packet that names a key it holds
  ## but cannot open (code 18, wrong secret key), which is what a corrupted or
  ## forged packet looks like. That is skippable only when every failure was
  ## code 17 or the keyring holds none of the keys the record names.
  if not gpgStatusHas(status, "NO_SECKEY"):
    return false
  let codes = pkdecryptCodes(status)
  if codes.len > 0 and codes.allIt(it == 17):
    return true
  not encToKeyIds(status).anyIt(holdsSecretKey(it))

proc gpgAgentRefused*(status: string, code: int): bool =
  ## True when gpg failed only because the agent refused a session-key
  ## decrypt with "wrong secret key" (code 18). Under several concurrent
  ## decrypts the agent returns this now and then for records that decrypt
  ## on the next attempt. A corrupted or forged packet fails every time, so
  ## a retry cannot accept anything a single decrypt would refuse.
  code != 0 and pkdecryptCodes(status).anyIt(it == 18)

const gpgDecryptAttempts* = 3

proc gpgDecrypt*(cfg: GpgConfig, inPath, outPath: string, verifySig = false) =
  ## Decrypt a GPG-encrypted file to a target path. With `verifySig` the
  ## signature must come from a key `cfg` names. Plaintext is written to a
  ## descriptor this process opened, not to a path gpg can follow.
  let allowed = if verifySig: vaultSigners(cfg) else: @[]
  var status = ""
  var code = 0
  var writeErr = 0
  withOwnedFd(outPath, fd):
    for attempt in 1 .. gpgDecryptAttempts:
      if not resetFile(fd):
        nvRaise(&"FATAL: cannot reset {outPath}")
      var args = @[
        "--batch", "--yes", "--quiet", "--status-fd", "2",
        "--no-auto-key-retrieve", "-d", "-o", "-", "--", inPath]
      pinentryInsert(args)
      let p = nvSpawn("gpg", args, {poUsePath})
      var none = ""
      let got = exchangeProcess(p, none, fd)
      status = got.err
      code = got.code
      writeErr = got.writeErr
      if not gpgAgentRefused(status, code):
        break
  let problem = gpgVerdict(status, inPath, code, verifySig, allowed)
  if problem.len > 0 or writeErr != 0:
    shredRegular(outPath)
    if problem.len > 0:
      nvRaise(problem, gpgFailureCode(status))
    nvRaise(&"FATAL: gpg decrypt failed writing {outPath}")

proc gpgDecryptToString*(cfg: GpgConfig, inPath: string, verifySig = false,
                         checkPresent = false, limit = 0): string =
  ## `limit` is the most bytes gpg may write, 0 for no limit. OpenPGP
  ## compresses, so a small file can decrypt to any size.
  let allowed = if verifySig or checkPresent: vaultSigners(cfg) else: @[]
  var status = ""
  var code = 0
  for attempt in 1 .. gpgDecryptAttempts:
    var args = @["--batch", "--yes", "--quiet", "--status-fd", "2",
                 "--no-auto-key-retrieve"]
    if limit > 0:
      args.add(@["--max-output", $limit])
    args.add(@["-d", "-o", "-", "--", inPath])
    pinentryInsert(args)
    let p = nvSpawn("gpg", args, {poUsePath})
    var none = ""
    let got = exchangeProcess(p, none, -1)
    result = got.output
    status = got.err
    code = got.code
    if not gpgAgentRefused(status, code):
      break
    burnString(result)
  let problem = gpgVerdict(status, inPath, code, verifySig, allowed, checkPresent)
  if problem.len > 0:
    burnString(result)
    nvRaise(problem, gpgFailureCode(status))

proc gpgDetachSign*(cfg: GpgConfig, inPath: string): string =
  ## A binary detached signature over the file at `inPath`, made by a key
  ## this vault allows to sign. The vault log signs its checkpoints this way:
  ## they are plaintext, so there is no encryption for the signature to ride.
  let signer = signingKey(cfg)
  var args = @[
    "--batch", "--yes", "--quiet", "--no-options",
    "--local-user", signer,
    "--detach-sign", "-o", "-", "--", inPath]
  pinentryInsert(args)
  let p = nvSpawn("gpg", args, {poUsePath})
  var none = ""
  let got = exchangeProcess(p, none, -1)
  if got.code != 0 or got.output.len == 0:
    nvRaise(&"FATAL: gpg sign failed (exit {got.code}):\n{got.err}",
            gpgFailureCode(got.err))
  got.output

proc gpgVerifiedSigners*(cfg: GpgConfig, sigPath, dataPath,
                         what: string): seq[string] =
  ## The primary fingerprints that signed the file. A note's four-byte
  ## key ID alone cannot say which key signed it.
  ##
  ## The keys are looked up before gpg reads the signature: a signature can
  ## carry a key, and a gpg set up to import it would make that key one of an
  ## address the config names.
  let allowed = vaultSigners(cfg)
  let args = @[
    "--batch", "--quiet", "--status-fd", "2", "--no-auto-key-retrieve",
    "--verify", "--", sigPath, dataPath]
  let p = nvSpawn("gpg", args, {poUsePath})
  var none = ""
  let got = exchangeProcess(p, none, -1)
  let status = got.err
  if got.code != 0 or gpgStatusHas(status, "BADSIG") or
     gpgStatusHas(status, "ERRSIG") or not gpgStatusHas(status, "GOODSIG"):
    nvRaise(&"FATAL: signature verification failed for {what}", 2)
  let problem = gpgSignerProblem(status, what, allowed)
  if problem.len > 0:
    nvRaise(problem, 2)
  validSigners(status)

proc gpgVerifyDetached*(cfg: GpgConfig, sigPath, dataPath, what: string) =
  ## Require a valid detached signature by a configured key.
  discard gpgVerifiedSigners(cfg, sigPath, dataPath, what)

proc gpgParallelism*(): int =
  let raw = getEnv("NIMVAULT_GPG_PARALLEL")
  if raw.len == 0:
    return 8
  try:
    result = parseInt(raw)
  except ValueError:
    return 8
  if result < 1: result = 1
  if result > 64: result = 64

proc streamDigest(f: File): string =
  var ctx = initSha_256()
  # Most files here are records of under a kilobyte, so the buffer is no
  # larger than the file.
  let chunk = clamp(getFileSize(f), 4096, 1024 * 1024).int
  var buf = newString(chunk)
  while true:
    let n = f.readBuffer(addr buf[0], chunk)
    if n <= 0: break
    if n < chunk:
      buf.setLen(n)
      ctx.update(buf)
      break
    ctx.update(buf)
  let d = ctx.digest()
  for i in 0 ..< d.len:
    result.add toHex(int(d[i]), 2)
  result = result.toLowerAscii()

proc sha256sum*(path: string): string =
  var f: File
  if not open(f, path, fmRead):
    nvRaise(&"FATAL: cannot open for hashing: {path}")
  defer: f.close()
  streamDigest(f)

proc vaultDigest*(path: string): string =
  let f = openVaultInput(path)
  defer: f.close()
  streamDigest(f)

proc sha256sumBytes*(data: string): string =
  var ctx = initSha_256()
  ctx.update(data)
  let d = ctx.digest()
  for i in 0 ..< d.len:
    result.add toHex(int(d[i]), 2)
  result = result.toLowerAscii()

proc trustSettings*(repo: string): seq[tuple[name, value: string]] =
  ## The settings of `.vault/config` that decide who can read the vault, whose
  ## signature counts and where plaintext goes. The file is plain text that
  ## anybody who can push can edit, so a checkout with a vault log remembers
  ## them (see `vaultlog`). Only the file is read: a flag or an environment
  ## variable is the choice of whoever runs the command.
  ##
  ## `sign_key` is left out: it names a private key on this machine, and a
  ## signature by the wrong one does not verify. For an ssh signer the keys in
  ## the allowed-signers file count as well as its name.
  let c = parseVaultConfig(repo / ".vault" / "config")
  var allowed = c.allowedSigners
  if allowed.len > 0 and (c.signer == "ssh" or
                          (c.signer.len == 0 and c.backend == "age")):
    let list = if allowed.startsWith("~/"): getHomeDir() / allowed[2 .. ^1]
               else: allowed
    allowed.add("\n" & (if fileExists(list): sha256sum(list) else: "missing"))
  for (name, value) in {"backend": c.backend, "recipient": c.recipient,
                        "wrap": c.wraps.join("\n"), "identity": c.identity,
                        "signer": c.signer, "allowed_signers": allowed,
                        "signer_identity": c.signerIdentity, "root": c.root}:
    result.add((name, value))
