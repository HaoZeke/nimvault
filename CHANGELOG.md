# Changelog

The [release history](CHANGELOG.rst) lists changes by version.

## [0.8.0](https://github.com/HaoZeke/nimvault/releases/tag/v0.8.0) - 2026-12-31

### Added

- With `nimvault unseal --keep-edits`, a file on disk stays when no seal
  ever stored its content. The run restores the other files, lists the
  kept ones and exits with 4. The setting `keep_edits = yes` in
  `.vault/config` does so on every run, and `--overwrite` takes the
  sealed copies for one run.

## [0.7.0](https://github.com/HaoZeke/nimvault/releases/tag/v0.7.0) - 2026-12-28

### Added

- Before retiring a signing key, run `nimvault log endorse --writer ID`
  while both keys are trusted. The new signer can preserve the writer's
  checkpoint without resetting the log.

### Fixed

- Each Git branch has its own writer ID and checkpoints. Switching
  branches keeps the rollback checks on both branches.
- `get` and `unseal` resolve a relative name from the same directory
  when the vault also holds names beginning with `~/`.

## [0.6.0](https://github.com/HaoZeke/nimvault/releases/tag/v0.6.0) - 2026-12-27

### Added

- Run the command on Windows x64 and Intel Macs. The Windows archive
  contains one executable. Check each download against `SHA256SUMS`.
- Use `nimvault log init` to start a signed history of the vault. A
  checkout remembers the checkpoints it verifies. Resetting the log
  starts a new epoch with the clock at one.
- Seal selected files by path. Use `check --public-only` to check a
  vault on a machine without the secret keys.

### Changed

- Split records hold their data keys. A change of recipient can update
  the records without encrypting every payload again.

### Fixed

- The API reference links back to the manual. Its pages share the
  guide's reader controls and project reports. The API index remembers
  the theme selected on a module page.
- All seven diagrams in the manual have text descriptions and darker
  labels on the coral backgrounds.
- A copied record under a different name cannot restore an old entry.
  An add that fails to write a record removes its new payload.
- `seal` checks the staged payload against the bytes the encryption
  process wrote. A mismatch stops the write before it replaces the file.

## [0.5.6](https://github.com/HaoZeke/nimvault/releases/tag/v0.5.6) - 2026-12-19

### Security

- Vault writes reject symbolic links. The release also tightens key
  handling, file locking and argument checks on encryption commands.
