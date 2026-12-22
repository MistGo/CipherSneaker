# CryptoSneaker

CryptoSneaker is a portable encrypted vault for Windows 10/11. Files are stored
as encrypted `.vault` containers with encrypted names and metadata, and can be
read without writing decrypted copies to disk. The application is a single
`CryptoSneaker.exe`; it needs no browser engine, WebView2 or Chromium.

> **Pre-release status.** No stable release exists yet. Formats and APIs may
> change until 1.0. The first stable release will freeze the block container
> format as version 1. See [ROADMAP.md](ROADMAP.md) and [FORMAT.md](FORMAT.md).

## Features

- **Vault Explorer.** Collapsible directory tree built from encrypted virtual
  paths (folders first, directories start collapsed). Drag-and-drop files and
  folders for recursive import with empty-directory markers, import preview,
  compression toggle with saved-bytes statistics and optional TTL in days.
  Export files or directory trees with AEAD/SHA-256 verification, edit text in
  the internal editor, open **History**, and best-effort zero-overwrite delete.
  Search virtual paths (`Ctrl+F`), pin favorites and filter by favorites.
- **Read-only and Work sessions.** Choose Built-in explorer (default),
  Read-only drive or Work session before unlocking. Read-only mode blocks
  mutations and hides expired entries without purging them.
- **Secure Viewer.** PNG, JPEG, WebP, UTF-8 text/source files and PDF. Text of
  any size is paged through authenticated 1 MiB range reads; unknown
  extensions are detected from content. PDF pages render on demand. Images and
  PDFs are decrypted into memory as a whole. Text selection in the viewer is
  disabled.
- **Internal Text Editor.** Creates and edits UTF-8 text files in memory by
  content, regardless of extension/MIME type. Saves encrypt atomically into
  `.vault`; the buffer is zeroized on close/lock and a screenshot alarm hides
  it without discarding the buffer.
- **Document history and Crash Recovery.** The newest 10 snapshots (up to
  32 MiB combined container bytes) per document, named checkpoints, encrypted
  `.csversions-*` archives and restore with confirmation. Encrypted
  `.cswrite-*` journals and `.csdraft-*` drafts let Crash Recovery classify and
  recover interrupted saves on unlock.
- **Mount Drive (WinFsp 2.x).** Native drive with lazy range reads, zeroizing
  write buffers, atomic persistence after a 300 ms debounce, vault directory
  lock, case-insensitive paths keeping stored parent casing, move transactions
  and normal/forced unmount. Requires `winfsp-x64.dll`; without it the portable
  viewer and explorer still work.
- **Notes, favorites and private clipboard.** Encrypted `.cryptosneaker-notes`
  stores Secure Notes (Markdown preview, autosaved drafts, 10 checkpoints per
  note) and favorites. Text copied through the app uses the Windows clipboard
  exclusion format and is cleared after 30 seconds if the clipboard sequence
  did not change.
- **Backup & Restore.** Independent `.csbackup` generations containing wrapped
  settings, an encrypted manifest and verified ciphertext payloads. Verify,
  Test Recovery into a temporary directory, and Restore into a new folder.
- **Vault Doctor.** Read-only Quick scan and Full verification + Duplicate
  Finder, compression/statistics, encrypted inventory baseline and a portable
  diagnostics JSON without names, paths, hashes or error text. Isolated mode can
  open the vault without replaying move journals or purging expired entries.
- **Windows protection.** `WDA_EXCLUDEFROMCAPTURE`, background threat/screenshot
  monitor, auto-lock, Panic Lock, secure clipboard and executable SHA-256
  integrity check.

## Security model

### Cryptography

- **Envelope keys.** Creating a vault generates a random 32-byte vault master
  key. The master password is stretched with **Argon2id** (RFC 9106; default
  64 MiB, 3 passes, 4 lanes, fresh random salt). An optional 64-byte key file
  (`master.key`) is mixed in with HKDF-SHA256. The master key is stored in
  `.vault-config.json` wrapped (XChaCha20-Poly1305) under the password key and
  independently under a 24-character Base32 recovery code.
- **Optional TOTP.** RFC 6238, 30-second steps, 6 digits, ±1 step tolerance.
  It can be enabled/disabled at setup or later while unlocked. TOTP is an
  application-level second step, not part of the key-encryption key; the
  recovery code bypasses it.
- **Per-file containers.** Each `.vault` file has a random 16-byte HKDF salt,
  random header nonce and random block/footer nonce prefix. Separate
  `header_key`, `body_key` and `footer_key` are derived with HKDF-SHA256; the
  authenticated cipher suite ID is appended to every HKDF label and bound into
  all AAD. Only suite 1 (XChaCha20-Poly1305) is implemented today; additional
  suites are planned.
- **Block format.** Plaintext is split into independent 64 KiB blocks. Each
  block is compressed with Zstandard only if that makes it smaller, then
  encrypted with XChaCha20-Poly1305 using its own nonce and AAD. The encrypted
  JSON header stores name, size, timestamps, MIME type, virtual path, directory
  marker and optional expiry. The encrypted footer stores the offset table,
  plaintext SHA-256, compression option and body end. Full decryption verifies
  the SHA-256; range reads authenticate only the footer and overlapping blocks.
  Truncation, reordering, appended data and cross-file splicing are rejected.
  See [FORMAT.md](FORMAT.md) for the byte-level specification.
- **Key hygiene.** Keys and decrypted buffers are wiped with `zeroize`; secrets
  never appear in `Debug` output or logs. `LockedBuffer` (`VirtualLock`) and
  DPAPI `CryptProtectMemory` helpers are available for memory hardening.

### Vault settings, recovery and throttling

`.vault-config.json` holds only wrapped keys and public parameters: Argon2id
salt and cost, key-file flag, password/recovery wraps, TOTP flag and (when
enabled) the sealed TOTP secret. It never stores the password, key file, master
key, recovery code or failed-attempt state.

- **Recovery code** is always generated at setup and must be confirmed as saved
  before settings are written. It can be revealed for 30 seconds, copied with
  automatic clipboard clearing, or saved as a plaintext TXT file with a
  warning.
- **TOTP toggle.** Disabling requires a current code and removes the sealed
  secret. Enabling generates a new secret, shows a QR code and requires
  confirming the first code.
- **Recovery reset.** A valid recovery code unwraps the master key and allows a
  new password, optional new TOTP enrollment and a new recovery code. Existing
  `.vault` files stay readable because the master key is unchanged.
- **Password change** rewrites only the password wrap; TOTP and recovery code
  remain valid.
- **Failed-attempt throttling.** Wrong passwords, TOTP codes and recovery codes
  share one counter in `.vault-state.json`. The first 4 failures are free;
  delays then grow 30 s, 1 min, 2 min, 5 min, 15 min, 30 min, 1 h. Blocked
  attempts are rejected before Argon2id runs; successful unlock/recovery resets
  the counter; moving the clock backwards cannot shorten the delay. There is no
  automatic vault wipe.

### Windows protection

- `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the CryptoSneaker
  window from software screenshots and screen recording.
- The background monitor checks `PrintScreen` and clipboard image formats
  (`CF_BITMAP`, `CF_DIB`, `CF_DIBV5`, `PNG`) every **100 ms**, and scans
  processes every **1.5 s** (dangerous capture tools; medium built-in Windows
  components only with a visible non-cloaked window). Events wake the UI
  immediately instead of waiting for the next repaint.
- On detection the monitor tries to clear the clipboard image if unchanged and
  the UI hides Secure Viewer, internal editor text, Secure Notes, setup/TOTP
  secrets and recovery previews until **Show again**.
- Auto-lock triggers after 5 minutes idle, on window minimize and on normal
  close. Panic Lock discards pending writes. External editors on a mounted drive
  are outside capture protection.

### Integrity and recovery

- New containers and exports are written to a temporary file, flushed with
  `sync_all` and renamed; failed exports are cleaned up.
- Document saves journal the intended write (`.cswrite-*`), checkpoint the
  previous content, verify and sync the draft ciphertext, then rename into
  place. Crash Recovery classifies leftover journals as Completed, Interrupted,
  Recoverable, Expired or Conflict and never replays over a changed file.
- Tree moves use an encrypted `.cryptosneaker-move` journal with separate key
  derivation and SHA-256 digests; recovery either finishes cleanup or rolls back
  partial copies. Conflicts block normal access; Vault Doctor shows the plan.
- Backups include `.vault-config.json`, notes, inventories and history archives;
  manifests, settings hash and every payload are verified. Restore never merges
  into an existing folder.
- The executable verifies its appended 40-byte SHA-256 trailer (`CSH25601`); a
  mismatch blocks the UI. This is tamper evidence, not a digital signature.

## Vault directory files

| Path | Purpose |
|---|---|
| `*.vault` | Encrypted containers (flat directory; names/paths are inside the header) |
| `.vault-config.json` | Wrapped keys and public vault settings |
| `.vault-state.json` | Failed-attempt counter and last failure time |
| `.csversions-*` | Encrypted per-document version archive (names, dates, prior ciphertext) |
| `.cswrite-*`, `.csdraft-*` | Document save journal and verified draft ciphertext |
| `.cryptosneaker-move` | Encrypted move transaction journal |
| `.cryptosneaker-notes` | Encrypted Secure Notes and favorites |
| `.cryptosneaker-inventory` | Encrypted Vault Doctor baseline |
| `.cryptosneaker-mount.lock` | Active session lock |
| `*.csbackup/` | Backup generations (usually stored on another disk) |

## Project layout

```text
src/
├── crypto.rs          # Argon2id, HKDF-SHA256, XChaCha20-Poly1305, key types
├── vault_format/      # block container: mod, header, block, footer, reader,
│                      # writer, verification, range_cache
├── auth/              # auth mod, config, password, totp, throttle
├── storage/           # mod (Progress/Space), transactions, backup, health, verified
├── versions.rs        # document history and crash-recovery journal
├── app/               # mod, session, import, export, editor, recovery, backup,
│                      # daily, doctor_ui, jobs
├── mount/             # mod (VFS), winfsp.rs (adapter), tests.rs
├── win_security.rs    # capture protection, monitor, DPAPI, VirtualLock, idle helpers
├── integrity.rs       # startup SHA-256 self-check via appended trailer
├── ui.rs              # egui interface and Secure Viewer
├── main.rs            # eframe entry point
└── lib.rs             # library root
scripts/
├── seal_exe.py        # appends integrity trailer after a release build
└── release_sign.py    # Ed25519 keygen/sign/verify via OpenSSH ssh-keygen
tests/                 # integration tests and frozen format vector
```

## Build, test and release

```powershell
cargo test --locked --offline
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo doc --no-deps
cargo build --release --locked --offline
python scripts\seal_exe.py target\release\CryptoSneaker.exe
```

The release build produces `target\release\CryptoSneaker.exe`; run
`seal_exe.py` after every release build. Windows ignores the appended PE
trailer, and the sealed executable stays runnable. When WinFsp 2.x is installed,
`cargo test` also runs a real-drive roundtrip test (file I/O, Unicode names,
pagination, rename/delete, Git workflow, remount persistence, normal and forced
unmount); otherwise that test is skipped.

Release signing uses OpenSSH `ssh-keygen` through `scripts/release_sign.py`
(`keygen`, `sign`, `verify`). Keep the private key outside the repository and
publish only the `.pub` file and detached `.sig`. No release signing key has
been generated or published yet.

## Limits and honest notes

- **Secure deletion is best effort.** Zero-overwrite before unlink cannot
  guarantee erasure on SSDs, NTFS journals, Volume Shadow Copies, backups or
  cloud sync. Deleting large folders overwrites each container synchronously on
  the UI thread, so the interface can pause while zeros are written and synced.
- **Screen protection is not absolute.** It does not stop a camera pointed at
  the screen. Threat-monitor warnings are best effort: process names can be
  spoofed, tool lists are incomplete, some tools consume `PrintScreen` before
  polling sees it, and copying an ordinary image also triggers the clipboard
  alarm.
- **Self-hash is tamper evidence, not a signature.** Anyone who patches the
  executable can recompute the trailer; authenticity relies on the detached
  Ed25519 release signature.
- **TOTP and throttling are local best-effort guards.** With `.vault-config.json`
  password guesses can be tested offline without TOTP, and deleting or editing
  `.vault-state.json` resets throttling. Setting the clock forward bypasses a
  delay.
- **Memory is not perfectly erasable.** GUI text rendering, font atlases,
  textures and graphics-driver caches cannot be guaranteed to be wiped.
- **TTL is best effort.** Expired files are rejected by decrypt/export and
  deleted during unlock/refresh/access; nothing runs while the app is closed,
  old backups retain ciphertext, and moving the clock backwards bypasses expiry.
- **Import/export.** Import skips overlapping vault/source trees, reparse points
  and multiply-linked files; original deletion is offered only after full
  container verification and uses the same exclusive source handle. An I/O
  error after overwriting starts can leave a partially overwritten original.
  Export decrypts files to disk and can leave temporary plaintext only if
  cleanup fails after a crash.
- **Mount Drive requires WinFsp 2.x.** It is an MVP filesystem: no reparse
  points, named streams, extended attributes or real byte-range locking; it
  returns a default per-mount security descriptor, not per-file Windows ACLs.
  Writes and tree moves buffer affected plaintext/ciphertext in RAM. Other
  same-user processes can read the mounted drive by design.
- **Not yet hardened for release.** No external security audit, Authenticode
  signature or automatic updater; process mitigation policies are available as
  helpers but not applied automatically.

## License

Licensed under the MIT License (`LICENSE`, SPDX: `MIT`).
