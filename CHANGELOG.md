# CipherSneaker changelog

## 2026-12-28 — documentation and verification refresh

- Updated the README and container-format specification to describe all three
  supported cipher suites, including Kuznyechik-MGM nonce rules and RFC 9058
  primitive vectors.
- Documented the current release limitations, the transitive `zbus` advisory
  reported by `cargo audit`, and the actual test-suite size.
- Clarified that restore must receive the generated `.csbackup` folder itself,
  and that process mitigation policies are applied during app initialization.
- Moved superseded planning documents to the ignored `.archive/` directory.

## 2026-12-26 — Kuznyechik-MGM suite

- Added Kuznyechik-MGM as cipher suite 3 with 16-byte nonces and 128-bit
  authentication tags.
- Added suite-specific nonce-slot validation and selectable new-file support.
- Added RFC 9058 examples and vault-format coverage for roundtrips,
  authentication failures and suite selection.

## Security remediation

### Security fixes

- **WinFsp DLL hijacking** — removed the current-working-directory DLL candidate
  and restricted loading to absolute Program Files paths with
  `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`.
- **Emergency lock race** — deny `WM_QUERYENDSESSION` and
  `PBT_APMQUERYSUSPEND` until the lock tick stops workers, unmounts WinFsp,
  clears caches and drops key owners. Session requests are drained before other
  UI work.
- **Plaintext UI retention** — clear egui `TextEditState` undo history after
  every password, recovery, TOTP, editor, note and backup field render.
- **Protected-buffer allocation failures** — typed allocation, sealing and
  overflow errors now propagate through crypto, vault, mount, preview and
  editor paths. AEAD and `Write` implementations no longer report false
  success.
- **File TOCTOU and reparse-point races** — validate one regular-file handle and
  use it for hashing, encryption input, secure overwrite, flushing and Windows
  handle-based deletion.
- **Recovery-history loss** — delete the live container successfully before
  removing its encrypted version-history sidecar.
- **WinFsp FFI alignment** — use aligned `Vec<u64>` storage for `TOKEN_USER`
  and variable-length directory records.
- **UTF-16 boundary read** — check the maximum length before dereferencing
  WinFsp strings.
- **Process hardening lifecycle** — apply dynamic-code and extension-point
  mitigation policies during app initialization and fail closed when required
  policies cannot be enabled.
- **WinFsp lifecycle cleanup** — publish the global API only after drive
  selection and clean up the filesystem and context when mutex registration
  fails.
- **Secure-delete cancellation** — check cancellation after each overwrite chunk
  and stop before starting later files.

### Regression coverage

- Protected-buffer tests for fallible construction, impossible allocation,
  sealed mutation and redacted behavior.
- WinFsp tests for absolute DLL candidates and UTF-16 length boundaries.
- Power/session tests for suspend-query mapping and emergency lock ordering.
- Deletion tests for partial failures, chunk cancellation, zeroization and
  history ordering.
- Hard-link import verification and changed-source rejection.
- WinFsp mount and read-only drive integration tests.
- Vault-format tests for secure deletion of regular files and rejection of
  directories.
- RFC 9058 Kuznyechik-MGM primitive vectors and suite-3 vault roundtrips.

### Latest local verification

- `cargo fmt --all -- --check` passed.
- `cargo clippy --all-targets --locked -- -D warnings` passed.
- `cargo check --all-targets --locked` passed.
- `cargo test --locked` passed with **188 tests** and no failures.
- `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked` passed.
- `cargo audit` reported one transitive vulnerability in `zbus 5.19.0`
  (`RUSTSEC-2026-0724`) and three unmaintained transitive crates.
