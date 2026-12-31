## CLI dispatch for nimvault using cligen.

import std/[os, strutils, json]
import cligen

from ./gpg import GpgConfig, initGpgConfig, NimvaultError, nvNonInteractive
from ./vaultrepo import resolveVaultRepo, warnIfRootIsAmbiguous, gitRoot
from ./commands import nil
from ./version import Version
export Version

template cliRun(body: untyped) =
  try:
    body
  except NimvaultError as e:
    stderr.writeLine e.msg
    quit (if e.code <= 0: 1 else: e.code)
  except CatchableError as e:
    stderr.writeLine "FATAL: " & e.msg
    quit 1

template cliRunJson(asJson: bool, body: untyped) =
  ## JSON commands print one object on stdout. A failure is that object with
  ## `ok: false`, and the same message on stderr.
  try:
    body
  except NimvaultError as e:
    if asJson:
      stdout.write($( %* {"ok": false, "error": e.msg} ) & "\n")
    stderr.writeLine e.msg
    quit (if e.code <= 0: 1 else: e.code)
  except CatchableError as e:
    if asJson:
      stdout.write($( %* {"ok": false, "error": e.msg} ) & "\n")
    stderr.writeLine "FATAL: " & e.msg
    quit 1

proc resolve(recipient: string, vault = ""): (string, GpgConfig) =
  ## The vault repository need not be the one you are standing in; see
  ## `vaultrepo`. Everything else keys off whatever it resolves to.
  let repo = resolveVaultRepo(vault)
  let cfg = initGpgConfig(recipient, repo)
  warnIfRootIsAmbiguous(repo, cfg.configuredRoot)
  (repo, cfg)

proc prepare(recipient, vault: string, publicOnly, noninteractive: bool): (string, GpgConfig) =
  if noninteractive or getEnv("NIMVAULT_NONINTERACTIVE") == "1":
    nvNonInteractive = true
  let (repo, cfg0) = resolve(recipient, vault)
  var cfg = cfg0
  if publicOnly or getEnv("NIMVAULT_PUBLIC_ONLY") == "1":
    cfg.publicOnly = true
  (repo, cfg)

proc doSeal(path: seq[string] = @[], recipient = "", force = false, vault = "",
            publicOnly = false, noninteractive = false) =
  ## Paths select exact tracked files; no path seals every entry.
  ## `--force` re-encrypts every selected file.
  cliRun:
    let (repo, cfg) = prepare(recipient, vault, publicOnly, noninteractive)
    commands.seal(repo, cfg, force, path)

const KeptAnEdit = 4
  ## Exit code of an `unseal` that restored the rest and left an edited file.

proc doUnseal(path: seq[string] = @[], recipient = "", allowUnsigned = false,
              vault = "", keepEdits = false, overwrite = false) =
  ## With no path this restores the whole vault, which is the long-standing
  ## behaviour. Naming paths restores only those, and a directory restores
  ## everything beneath it. `--keep-edits` leaves a file with an edit that no
  ## seal stored, names it and exits 4. `keep_edits = yes` in `.vault/config`
  ## makes that the rule for the vault, and `--overwrite` lifts it once.
  if keepEdits and overwrite:
    stderr.writeLine "usage: nimvault unseal [PATH...] [--keep-edits | --overwrite]"
    quit 1
  cliRun:
    var (repo, cfg) = resolve(recipient, vault)
    if keepEdits or overwrite:
      cfg.keepEdits = keepEdits
    if commands.unseal(repo, cfg, allowUnsigned, path).len > 0:
      quit KeptAnEdit

proc doAdd(path: seq[string], recipient = "", noGitignore = false, vault = "",
           publicOnly = false, noninteractive = false) =
  if path.len != 1:
    stderr.writeLine "usage: nimvault add <path>"
    quit 1
  cliRun:
    let (repo, cfg) = prepare(recipient, vault, publicOnly, noninteractive)
    commands.add(repo, path[0], cfg, noGitignore)

proc doAddDir(path: seq[string], recipient = "", noGitignore = false,
              vault = "", publicOnly = false, noninteractive = false) =
  if path.len != 1:
    stderr.writeLine "usage: nimvault add-dir <directory>"
    quit 1
  cliRun:
    let (repo, cfg) = prepare(recipient, vault, publicOnly, noninteractive)
    commands.addDir(repo, path[0], cfg, noGitignore)

proc doGet(path: seq[string], recipient = "", allowUnsigned = false, vault = "") =
  ## Print one entry's plaintext on stdout. Deliberately quiet: the output is
  ## meant to be read by another program, so nothing decorative may share the
  ## stream with a secret.
  if path.len != 1:
    stderr.writeLine "usage: nimvault get <path>"
    quit 1
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    stdout.write(commands.get(repo, path[0], cfg, allowUnsigned))

proc doRm(path: seq[string], recipient = "", vault = "") =
  if path.len != 1:
    stderr.writeLine "usage: nimvault rm <path>"
    quit 1
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.remove(repo, path[0], cfg)

proc doMv(paths: seq[string], recipient = "", vault = "") =
  if paths.len != 2:
    stderr.writeLine "usage: nimvault mv <old-path> <new-path>"
    quit 1
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.move(repo, paths[0], paths[1], cfg)

proc doList(recipient = "", vault = "") =
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.list(repo, cfg)

proc doStatus(recipient = "", vault = "", json = false, noninteractive = false) =
  cliRunJson json:
    let (repo, cfg) = prepare(recipient, vault, false, noninteractive)
    if json:
      stdout.write commands.statusJson(repo, cfg)
    else:
      commands.status(repo, cfg)

proc doRotate(recipient = "", rekey = false, adopt = false, vault = "") =
  ## Rewrap the data keys to the current recipients. `--rekey` re-encrypts every
  ## payload instead, which is the only form that answers a key compromise.
  ## `--adopt` signs unsigned public-key fragments into `.vault/e/`.
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.rotate(repo, cfg, rekey, adopt)

proc doGc(recipient = "", dryRun = false, vault = "") =
  ## Remove blobs no manifest entry points at.
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.gc(repo, cfg, dryRun)

proc doCheck(recipient = "", vault = "", json = false, noninteractive = false,
             publicOnly = false, digests = "", writeDigests = "",
             requireLog = false) =
  ## Compare every payload with the manifest, and every file with the vault log
  ## when there is one. `--public-only` uses no secret key: it compares with the
  ## log, or without one with the blob-index, which detects accidental drift
  ## only. Exits 2 when anything is off, so a hook or a CI job can gate on it.
  ## `--digests` compares ciphertext hashes to a previous list. `--write-digests`
  ## records the list that is on disk now.
  cliRunJson json:
    let (repo, cfg) = prepare(recipient, vault, publicOnly, noninteractive)
    let code = commands.check(repo, cfg, digests, writeDigests, json, requireLog)
    if code != 0:
      quit code

proc doScan(path: seq[string], recipient = "", vault = "", cached = false,
            rev = "", remote = "") =
  ## Walk a tree, or with `--cached` the index, or with `--rev` commits.
  ## `--cached` and `--rev` take no path: they read git, not the worktree.
  if (cached and rev.len > 0) or ((cached or rev.len > 0) and path.len > 0) or
     path.len > 1 or (remote.len > 0 and rev.len == 0):
    stderr.writeLine "usage: nimvault scan [PATH] [--cached | --rev REV [--remote NAME]]"
    quit 1
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    if cached or rev.len > 0:
      let here = gitRoot()
      let content = if here.len > 0: here else: repo
      if cached:
        commands.scanCached(repo, cfg, content)
      else:
        commands.scanRev(repo, cfg, content, rev, remote)
    else:
      let targetArg = if path.len == 0: "." else: path[0]
      let target = if targetArg.isAbsolute: targetArg else: getCurrentDir() / targetArg
      commands.scan(repo, target, cfg)

proc doWho(path: seq[string] = @[], recipient = "", vault = "", json = false,
          noninteractive = false) =
  ## With no path, recipients for each vaulted file. With paths, the wrap
  ## rule for those paths and nothing is decrypted.
  cliRunJson json:
    let (repo, cfg) = prepare(recipient, vault, false, noninteractive)
    commands.who(repo, cfg, path, json)

proc doLock(recipient = "", allowUnsigned = false, vault = "") =
  cliRun:
    let (repo, cfg) = resolve(recipient, vault)
    commands.lockPlaintext(repo, cfg, allowUnsigned)

proc doInit(recipient = "", vault = "") =
  cliRun:
    let repo = resolveVaultRepo(vault)
    commands.initVault(repo, recipient)

proc doHook(recipient = "", vault = "") =
  cliRun:
    let repo = resolveVaultRepo(vault)
    commands.installHooks(repo)

proc doDoctor(recipient = "", vault = "", json = false, noninteractive = false,
              publicOnly = false) =
  cliRunJson json:
    let (repo, cfg) = prepare(recipient, vault, publicOnly, noninteractive)
    let code = commands.doctor(repo, cfg, json)
    if code != 0:
      quit code

proc doLog(args: seq[string] = @[], recipient = "", vault = "", dir = "",
           writer = "", reset = false, json = false, noninteractive = false) =
  ## The signed, append-only log of the files under `.vault/`.
  ## `status` (the default) lists writers and files that differ. `init`
  ## starts the log. `accept [PATH...]` signs files as they are.
  ## `endorse --writer ID` signs an existing writer's checkpoint.
  ## `export --dir DIR` writes tlog-tiles trees. `repin` accepts the
  ## current logs and settings as this branch's baseline.
  let action = if args.len > 0: args[0] else: "status"
  let rest = if args.len > 1: args[1 .. ^1] else: @[]
  # A flag of another action is refused: `repin --writer A` would otherwise
  # forget every writer.
  if (rest.len > 0 and action != "accept") or (reset and action != "init") or
     (dir.len > 0 and action != "export") or
     (writer.len > 0 and action notin ["export", "endorse"]) or
     (action == "endorse" and writer.len == 0) or
     (json and action != "status"):
    stderr.writeLine "usage: nimvault log [status [--json] | init [--reset] | " &
      "accept [PATH...] | endorse --writer ID | " &
      "export --dir DIR [--writer ID] | repin]"
    quit 1
  cliRunJson json:
    let (repo, cfg) = prepare(recipient, vault, false, noninteractive)
    commands.logCommand(repo, cfg, action, rest, dir, writer, reset, json)

proc doVersion() =
  ## Print package version (also via --version / -V before dispatch).
  echo "nimvault ", Version

proc main*(args: seq[string] = commandLineParams()) =
  ## Entry used by nimvault.nim when isMainModule.
  # Early version flags — cligen's multi-dispatch does not wire package version by default.
  if getEnv("NIMVAULT_NONINTERACTIVE") == "1":
    nvNonInteractive = true
  for a in args:
    if a in ["--version", "-V", "version"]:
      doVersion()
      return
  const rh = "GPG recipient key id (or use .vault/config / NIMVAULT_GPG_RECIPIENT)"
  const vh = "vault repository holding .vault/ (or NIMVAULT_VAULT_REPO, or a " &
             ".nimvault pointer file)"
  const poh = "use no secret key: compare files to the signed vault log, or " &
              "without a log to the blob-index (accidental drift only)"
  dispatchMulti(
    [doSeal, cmdName = "seal", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "path": "seal only these exact tracked files (default: all)",
             "force": "re-encrypt every selected file, not only changed ones",
             "publicOnly": "leave sealed records untouched; do not use a secret key",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doUnseal, cmdName = "unseal", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "allowUnsigned": "accept records with no signature; a present one must verify",
             "keepEdits": "leave a file with an edit that no seal stored; exit 4",
             "overwrite": "write the sealed copy over an edit, also with keep_edits",
             "path": "restore only these entries (default: all)"}],
    [doAdd, cmdName = "add", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "noGitignore": "do not append path to .gitignore",
             "publicOnly": "encrypt to public keys; do not read the manifest",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doAddDir, cmdName = "add-dir", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "noGitignore": "do not append paths to .gitignore",
             "publicOnly": "encrypt to public keys; do not read the manifest",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doRm, cmdName = "rm", positional = "path", help = {"recipient": rh, "vault": vh}],
    [doGet, cmdName = "get", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "allowUnsigned": "accept records with no signature; a present one must verify"}],
    [doMv, cmdName = "mv", positional = "paths", help = {"recipient": rh, "vault": vh}],
    [doList, cmdName = "list", help = {"recipient": rh, "vault": vh}],
    [doStatus, cmdName = "status",
     help = {"recipient": rh, "vault": vh,
             "json": "one JSON object on stdout",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doCheck, cmdName = "check",
     help = {"recipient": rh, "vault": vh,
             "json": "one JSON object on stdout; exit 2 when inconsistent",
             "noninteractive": "fail instead of prompting for a passphrase",
             "publicOnly": poh,
             "requireLog": "fail when the vault has no signed log",
             "digests": "compare ciphertext hashes to this previous list",
             "writeDigests": "write the ciphertext hashes that are on disk now"}],
    [doGc, cmdName = "gc",
     help = {"recipient": rh, "vault": vh,
             "dryRun": "list orphans without removing them"}],
    [doRotate, cmdName = "rotate",
     help = {"recipient": rh, "vault": vh,
             "rekey": "re-encrypt every payload, not just the key wrapping",
             "adopt": "sign unsigned .vault/a/ fragments into .vault/e/; a signed path or id wins"}],
    [doScan, cmdName = "scan", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "cached": "scan the git index instead of the worktree",
             "rev": "scan blobs introduced by a commit or A..B range",
             "remote": "with --rev, skip commits this remote's tracking refs reach"}],
    [doWho, cmdName = "who", positional = "path",
     help = {"recipient": rh, "vault": vh,
             "path": "report the wrap rule for these paths without opening the vault",
             "json": "one JSON object on stdout",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doLock, cmdName = "lock",
     help = {"recipient": rh, "vault": vh,
             "allowUnsigned": "accept records with no signature; a present one must verify"}],
    [doInit, cmdName = "init",
     help = {"recipient": rh, "vault": vh}],
    [doHook, cmdName = "hook",
     help = {"recipient": rh, "vault": vh}],
    [doDoctor, cmdName = "doctor",
     help = {"recipient": rh, "vault": vh,
             "json": "one JSON object on stdout",
             "noninteractive": "fail instead of prompting for a passphrase",
             "publicOnly": "do not use a secret key"}],
    [doRm, cmdName = "remove", positional = "path",
     help = {"recipient": rh, "vault": vh}],
    [doLog, cmdName = "log", positional = "args",
     help = {"recipient": rh, "vault": vh,
             "args": "status (default), init, accept [PATH...], endorse, export or repin",
             "dir": "with export, the directory the tlog-tiles trees go under",
             "writer": "writer ID to endorse or export",
             "reset": "with init, drop the existing logs and start from the files on disk",
             "json": "with status, one JSON object on stdout",
             "noninteractive": "fail instead of prompting for a passphrase"}],
    [doVersion, cmdName = "version"],
  )

when isMainModule:
  main()
