# CryptoSneaker

CryptoSneaker is a portable encrypted vault for Windows 10/11. It keeps files
in encrypted `.vault` containers, shows real names and details only after the
vault is unlocked, and lets you read files without saving decrypted copies to
disk.

The application is a single portable `CryptoSneaker.exe`. It does not need a
browser engine, WebView2 or Chromium.

> **Pre-release status.** There is no stable release yet. Formats and APIs may
> change freely until 1.0. The first stable release will freeze the block
> container format as version 1. See [ROADMAP.md](ROADMAP.md) for the plan.

## Project status

| Stage | Content | Status |
|---|---|---|
| 1 | Repository setup, `Cargo.toml`, `.gitignore` | Done |
| 2 | `src/crypto.rs`, block-based `src/vault_format/` | Done |
| 3 | `src/auth/` (envelope keys, optional TOTP, recovery, attempt throttling) and `src/win_security.rs` | Done |
| 4 | `src/app/`, `src/ui.rs`, `src/main.rs`, Secure Viewer | Done (MVP) |
| 5 | `src/mount/` - native WinFsp Mount Drive, block-backed VFS, 300 ms debounce, vault lock | Done (requires WinFsp 2.x installed; real-drive tests pass) |

## How the vault protects files

CryptoSneaker uses the envelope key model:

1. When the vault is created, CryptoSneaker generates a random **vault master
   key** (32 bytes).
2. The **master password** is stretched with **Argon2id** (RFC 9106). Default
   cost: 64 MiB of memory, 3 passes, 4 lanes. A fresh random salt is generated
   from the OS CSPRNG for every vault and every password change.
3. If an optional **key file** (`master.key`, 64 random bytes) is enabled, the
   password key is mixed with it using HKDF-SHA256.
4. The master key is stored in `.vault-config.json`, wrapped (encrypted) with
   the password key and with an independent key derived from a **24-character
   recovery code**.
5. Optional **TOTP** two-factor authentication (RFC 6238) uses 30-second steps,
   6 digits and ±1 step of clock tolerance. TOTP can be enabled or disabled
   when creating the vault and toggled later while unlocked.
6. Each `.vault` file has its own random salt and random nonces. Separate
   `header_key`, `block_key` and `footer_key` subkeys are derived from the
   vault master key and the file salt with HKDF-SHA256.
7. The file is split into independent 64 KiB plaintext blocks. Each block is
   compressed with Zstandard only when that makes it smaller, then encrypted
   with **XChaCha20-Poly1305** using its own nonce and associated data.

Keys and decrypted buffers are wiped with `zeroize`. Keys never appear in
`Debug` output or logs.

### Vault settings and recovery

`.vault-config.json` contains only wrapped keys and public parameters: Argon2id
salt and cost, key-file flag, password-wrapped master key, recovery-wrapped
master key, TOTP flag and (only while TOTP is enabled) the encrypted TOTP
secret. It never contains the password, key file, master key, recovery code,
TOTP secret, or failed-attempt runtime state. Failed-attempt state lives in a
separate `.vault-state.json` file so errors during unlock do not rewrite the
cryptographic settings.

- **Key file.** `master.key` is exactly 64 random bytes, written only to a new
  file. If it is lost, the password alone cannot unlock the vault; the recovery
  code still can.
- **First setup.** The wizard has two steps: password/key file/TOTP option, and
  authenticator/recovery. TOTP is optional. The recovery code is always
  generated and the user must confirm it was saved before the settings are
  written. It can be revealed for 30 seconds, copied with automatic clipboard
  clearing, or saved as a plaintext TXT file with a warning.
- **TOTP toggle.** Disabling TOTP requires a current authenticator code and
  removes the sealed TOTP secret. Enabling TOTP generates a new secret, shows a
  QR code and requires confirming the first code before saving.
- **Recovery reset.** A valid recovery code unwraps the master key. The user can
  set a new password, choose whether to enroll a new authenticator and receive
  a new recovery code. Existing `.vault` files stay readable because the master
  key is unchanged.
- **Password change.** Rewrites only the password wrap; TOTP and the recovery
  code stay valid.
- **Failed-attempt throttling.** Wrong passwords, wrong TOTP codes and wrong
  recovery codes share one counter. The first 4 failures are free; delays are
  then 30 s, 1 min, 2 min, 5 min, 15 min, 30 min and 1 hour (capped at 1 hour).
  The counter and last-failure time live in `.vault-state.json` and survive
  restarts; blocked attempts are rejected before Argon2id runs; a successful
  unlock or recovery resets the counter. Moving the clock backwards cannot
  shorten the delay. There is no automatic vault wipe.

## Windows protection

- `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the CryptoSneaker
  window from software screenshots and screen recording.
- A background monitor checks `PrintScreen` and the clipboard for image formats
  (`CF_BITMAP`, `CF_DIB`, `CF_DIBV5`, `PNG`) every 100 ms, and scans running
  processes every 1.5 seconds, split into categories:
  - **dangerous** — dedicated capture/recording tools, reported whenever
    running;
  - **medium** — built-in Windows capture components, reported only when they
    own a visible, non-cloaked top-level window;
  - **harmless** — everything else.
  Events wake the UI immediately. On a detected screenshot attempt the monitor
  tries to clear the detected image if unchanged and the UI hides open content
  (Secure Viewer and internal Text Editor) until **Show again**.
- `CryptProtectMemory` / `CryptUnprotectMemory` and `LockedBuffer`
  (`VirtualLock`) helpers are available for hardening buffers.
- `SetProcessMitigationPolicy` is available as an explicit hardening helper; it
  is not applied automatically because blocking dynamic code can conflict with
  graphics drivers.
- Idle time (`GetLastInputInfo`) and minimized-window detection drive auto-lock.

## The `.vault` block format (pre-release, format version 1)

All integers are big-endian.

```text
prefix (70) | encrypted header | block 0 | block 1 | ... | encrypted footer | footer length (4)
```

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `VAULT\0\x01\0` |
| 8 | 16 | Random per-file salt for HKDF-SHA256 |
| 24 | 24 | XChaCha20-Poly1305 nonce for the encrypted header |
| 48 | 16 | Random prefix for block/footer nonces |
| 64 | 2 | Cipher suite ID (`u16`; `1` = XChaCha20-Poly1305) |
| 66 | 4 | `u32` encrypted header length `N` (ciphertext + tag) |
| 70 | `N` | Encrypted JSON metadata header |
| ... | ... | Independent blocks |
| ... | `F` | Encrypted footer (block offset table) |
| ... | 4 | `u32` footer length `F` |

- Header AAD is the complete 70-byte prefix. The cipher suite ID is part of the
  prefix, every AAD and every HKDF key label; unknown suite IDs are rejected.
  The header stores original name, original size, creation time and MIME type,
  plus an optional virtual relative path (`docs/report.pdf`), an optional
  directory marker flag and an optional expiry timestamp (`expires_at`).
  Directory markers use `inode/directory`, size zero and no blocks; physical
  `.vault` files stay flat in the vault directory. Expired entries are listed
  by metadata reads but decryption, export and range reads return `Expired`.
- Each block record is `[u64 index][u8 flags][3 reserved zero bytes][u32 stored_len][u32 plaintext_len]`
  followed by the AEAD ciphertext and 16-byte tag. Block nonce = 16-byte nonce
  prefix + 8-byte block index. Block AAD = prefix + encrypted header + record
  header. `flags = 1` means the block is Zstandard-compressed; compression is
  used only when it makes the block smaller.
- Blocks hold at most 64 KiB of plaintext. Every block except the last is
  exactly 64 KiB; the last block length is derived from the authenticated
  original size.
- Footer nonce = 16-byte nonce prefix + `u64::MAX`. Footer plaintext is
  `[u64 block_count][u64 body_end][32-byte plaintext SHA-256][u64 options][u64 offset]*`;
  footer AAD = prefix + encrypted header + `CSFTR001` + footer length. The
  footer authenticates the offset table, the full plaintext SHA-256, the
  compression option and the exact end of the body, so appended data,
  duplicated footers and reordering are rejected. Full decryption verifies the
  plaintext SHA-256 and rejects a mismatch; range reads authenticate only the
  footer and overlapping blocks.
- Random range reads authenticate only the footer and the blocks that overlap
  the requested range. Header-only metadata reads never touch the body.
- A new `.vault` file is written to a temporary file, flushed with `sync_all`,
  and only then renamed. Existing destinations are not overwritten.
- Legacy pre-release v1 raw and v2 whole-file Zstd containers are intentionally
  not supported anymore.

## Project layout

```text
├── Cargo.toml / Cargo.lock
├── README.md
├── ROADMAP.md
├── STANDARDS.md / AGENTS.md
├── LICENSE-APACHE
├── src/
│   ├── lib.rs             # library root
│   ├── crypto.rs          # Argon2id, HKDF, XChaCha20-Poly1305, keys
│   ├── vault_format/      # block container, range reads, file helpers, secure delete
│   │   ├── mod.rs         # shared types, metadata validation, file helpers
│   │   ├── header.rs      # prefix, header sealing/opening, AAD and nonces
│   │   ├── block.rs       # block record encode/read and compression
│   │   ├── footer.rs      # offset table footer encode/read
│   │   ├── reader.rs      # streaming, random-access and in-memory decryption
│   │   ├── writer.rs      # streaming and atomic file encryption
│   │   ├── verification.rs # structure inspection and metadata reads
│   │   └── range_cache.rs # session-local authenticated offset cache
│   ├── auth/              # wrapped keys, optional TOTP, recovery, throttling
│   │   ├── mod.rs         # public facade, errors, constants, atomic writes
│   │   ├── config.rs      # VaultConfig, VaultSetup, TOTP enrollment
│   │   ├── password.rs    # Keyfile, RecoveryCode, KEK derivation and sealing
│   │   ├── totp.rs        # TOTP codes, provisioning URI and QR matrix
│   │   └── throttle.rs    # persistent failed-attempt state
│   ├── storage/           # storage services
│   │   ├── mod.rs         # shared Progress and Space helpers
│   │   ├── transactions.rs # move journal and recovery plan
│   │   ├── backup.rs      # encrypted backup generations and test recovery
│   │   ├── health.rs      # read-only vault inspection and inventory
│   │   └── verified.rs    # verified source identity and disposal
│   ├── versions.rs        # document history and crash-recovery journal
│   ├── win_security.rs    # capture protection, monitor, DPAPI, VirtualLock, idle helpers
│   ├── integrity.rs       # startup SHA-256 self-check via appended trailer
│   ├── app/               # application state and workflows
│   │   ├── mod.rs         # app state, explorer actions, Secure Viewer
│   │   ├── session.rs     # unlock, lock, setup, TOTP, recovery, refresh
│   │   ├── import.rs      # recursive import, preview and verified source deletion
│   │   ├── export.rs      # streaming export jobs
│   │   ├── editor.rs      # internal text editor backend
│   │   ├── recovery.rs    # Crash Recovery and document history panel
│   │   ├── backup.rs      # Backup & Restore panel
│   │   ├── daily.rs       # Secure Notes, favorites, read-only/access UI
│   │   ├── doctor_ui.rs   # Vault Doctor panel
│   │   └── jobs.rs        # background job runner and document preview
│   ├── ui.rs              # egui interface and Secure Viewer
│   ├── main.rs            # eframe entry point
│   └── mount/
│       ├── mod.rs         # block-backed VFS, debounced writes, vault lock, unmount order
│       ├── winfsp.rs      # dynamic WinFsp adapter, callbacks, default security descriptor
│       └── tests.rs       # VFS tests and real WinFsp drive roundtrip
├── scripts/
│   ├── seal_exe.py        # appends the integrity trailer after a release build
│   └── release_sign.py    # Ed25519 keygen/sign/verify via OpenSSH ssh-keygen
├── tests/
│   ├── auth.rs
│   ├── crypto.rs
│   ├── vault_format.rs
│   └── vectors.rs         # frozen block-format test vector
├── FORMAT.md              # detailed .vault container specification
├── RESEARCH.md            # crypto agility and research backlog
└── .github/workflows/ci.yml
```

## Desktop application

`CryptoSneaker.exe` starts in the current working directory (or in the folder
passed as the first command-line argument). It contains:

- **Security status bar** at the top: capture protection state, capture tool and
  clipboard-image warnings, executable integrity status and **Panic Lock**.
- **Setup wizard** with two steps:
  1. **Password & key file** — sanitised password inputs, length counter, Caps
     Lock and keyboard-layout warnings, no outer whitespace, show/hide toggles,
     optional `master.key` and optional TOTP (on by default).
  2. **Authenticator & recovery** — QR code and first TOTP confirmation when
     enabled; hidden recovery code (Reveal 30 s / Copy with 30 s clipboard
     auto-clear / Save as TXT) and mandatory saved checkbox. Secrets hide on a
     screenshot alarm.
- **Lock screen** — password, key file picker, TOTP code only when TOTP is
  enabled, live retry countdown while throttled, and recovery reset flow. A
  password is tried once, exactly as typed.
- **Vault Explorer** - shows entries as a collapsible directory tree built
  from encrypted virtual paths (directories start collapsed, empty folders
  visible). Supports drag-and-drop of files and whole folders (recursive import
  with directory markers), optional per-import compression with saved-bytes
  advice, optional TTL in days, open in viewer, edit text in the internal
  editor, export of files or whole directory trees (AEAD + SHA-256 verified),
  best-effort zero-overwrite delete (deleting a directory marker removes all
  containers under its virtual path), "New text file", TOTP controls and Mount
  Drive. After a successful import, CryptoSneaker asks whether the original
  plaintext files/folders should be overwritten with zeros and deleted; nothing
  is deleted until the user confirms, and folders are offered only when their
  recursive import had no errors. Periodic refresh deletes expired containers;
  an expired file closes itself in the viewer.
- **Internal Text Editor** - creates new UTF-8 text files (any virtual path such
  as `Docs/note.md`) and edits existing UTF-8 text files directly in memory.
  Editing is decided by file content, not by extension or MIME type, so JSON
  saved with a custom extension can be edited too. There is no fixed editor
  size limit; very large files are loaded into memory as a whole and may be
  slow. Saving encrypts straight into a `.vault` container (temp file +
  `sync_all` + atomic rename); plaintext never touches disk. The editor buffer
  is zeroized on close/lock. Closing or locking discards unsaved changes;
  copy/paste uses the Windows clipboard. A screenshot alarm hides the editor
  text until **Show again** without discarding the buffer.
- **Mount Drive (Work Session)** - mounts the vault as a native WinFsp drive
  (`Z:` or the highest free letter). Requires `winfsp-x64.dll` from WinFsp 2.x
  installed on the machine; if it is missing, Mount Drive reports a clear
  error and the portable viewer keeps working. The engine is built on the
  block format: lazy encrypted range reads, in-memory zeroizing write buffers,
  atomic persistence after a 300 ms debounce, a vault directory lock file and
  normal unmount flushing pending writes. Paths are case-insensitive and keep
  the stored parent casing. The drive returns a valid default security
  descriptor owned by the current user, so Windows tools and Git accept it
  without a `safe.directory` override. External editors on the mounted drive
  are outside CryptoSneaker capture protection.
- **Secure Viewer** — PNG, JPEG, WebP, text/source files and PDF. Text files of
  any size are shown page by page using authenticated 1 MiB range reads, and
  text with an unknown extension/MIME type is detected from its content. PDF
  pages are rendered on demand, one page at a time, with no page-count limit.
  Images and PDF files are decrypted in memory as a whole, so their practical
  limit is available RAM. Text is not selectable, app-owned text is cleared on open,
  and a screenshot alarm hides content until **Show again**.
- **Executable integrity check** — verifies the SHA-256 stored in an appended
  40-byte trailer (`CSH25601` + digest). A mismatch blocks the UI.

Lock, minimize, idle timeout and normal close disconnect the drive and flush
pending writes. If saving fails, the UI blocks access and offers Retry save.
The disconnected session retains its key, dirty buffers and vault lock until
saving succeeds or Panic Lock explicitly discards them. Panic Lock skips the
final flush. Unsaved internal editor text is discarded on lock. Copied recovery
codes are scheduled to clear after 30 seconds.

### Large files and background jobs

Import, export, image decoding and PDF rendering use a background worker.
The progress view shows bytes processed and a percentage when the total is
known. Cancel and lock request a cooperative stop. A running decoder or OS
write may take time to return. Lock waits for cleanup. Cancelled imports keep
completed encrypted entries and never offer to erase the originals.

File export checks available space, streams authenticated blocks into a
temporary file beside the destination, syncs it and publishes it only after
full verification and a final expiry check. An existing file selected for
replacement stays intact on verification failure. Folder export stages a
new tree and refuses to merge into an existing folder. Cancellation and
errors trigger cleanup. A crash or failed cleanup can leave temporary
plaintext on the destination volume. Free-space checks cannot reserve space.

Text paging and WinFsp range reads reuse authenticated offset tables. Each
LRU cache holds at most 32 tables and 16 MiB of offsets. Larger tables and
files without a usable Windows version identifier use uncached reads.
Cache hits still authenticate the header and requested blocks. File identity,
size, change time, write time and encrypted header must match. Lock releases
the caches. The public standalone range functions remain uncached.

### Document history and crash recovery

The explorer lists directories before files at each level. Choose **History**
next to a document in the unmounted explorer to name a checkpoint or restore
a version. Restoring requires confirmation and keeps the current virtual path.
The editor and WinFsp save previous nonempty contents on replacement or flush.
Changes still waiting in the driver's memory are outside the journal.

- Each document keeps the newest 10 snapshots within 32 MiB of combined
  container bytes. Named checkpoints rotate under the same limits. Automatic
  history skips empty contents and files whose plaintext or encrypted container
  exceeds 32 MiB. A failed save can leave a checkpoint of the original.
- The encrypted `.csversions-*` archive contains names, dates and prior
  ciphertext. Backups include these archives. Moving a tree carries histories
  forward. Replacing a file retains the destination history and drops the
  temporary source's history.
- Restoring cannot extend expiry. Expired contents cannot be restored.
  Writable deletion and TTL purge unlink the corresponding archive.
  Read-only sessions leave it on disk. Existing backups remain independent.
- For document saves, the app writes an encrypted `.cswrite-*` journal,
  checkpoints the original, syncs and verifies a `.csdraft-*` ciphertext
  file, then publishes it by rename. Clean saves remove the journal.
  On unlock, **Crash Recovery** classifies remaining journals before automatic
  mounting. **Completed** means publication succeeded before cleanup stopped.
  **Interrupted** means no complete draft is available. **Recoverable** offers
  a 4 KiB text preview and recovery after rechecking the destination.
  A conflict or expired draft cannot be replayed. **Dismiss** discards the
  draft and journal. Preserve a copy before investigating damaged journals.
  Vault Doctor also reports save status without replaying operations.
- Tests simulate interruption after journal publication, history capture,
  partial and complete writes, sync and rename. They also inject disk-full
  and I/O errors. They do not model hardware write caches or guarantee
  durability after physical power loss.

### Move transactions and recovery

A writable session holds the vault lock from unlock through final flush.
While mounted, use the drive for file operations and unmount before returning
to the explorer. Single-container changes use a synced temporary file and an
atomic rename. Tree moves first persist dirty sources and record an encrypted
move journal in `.cryptosneaker-move`. The journal uses a separate derived key
and records physical names and SHA-256 digests of the encrypted containers.

Normal unlock and mount check this journal before indexing or expiry cleanup.
If all destination digests match, recovery finishes removing old containers.
If only some new files exist and the originals are intact, recovery removes
the matching partial copies. The journal is removed last. A conflict or an
unreadable journal blocks normal access. Keep the whole directory together,
including hidden files, and inspect with Vault Doctor. Do not delete the journal.
A failed cleanup blocks subsequent drive operations until retry succeeds.

The protocol depends on the underlying filesystem and device honoring synced
writes and atomic renames. It cannot guarantee durability on faulty media.
Tree moves currently buffer the encrypted destinations in memory and require
space for both trees. The journal is limited to 64 MiB.

### Vault Doctor

Open **Vault Doctor** from the unmounted explorer, or select **Open Vault
Doctor only** before unlocking to inspect a vault without replaying moves
or purging expired entries. Authentication still updates the attempt counter.
The isolated mode cannot save an inventory. It can observe a changing vault
if another process is writing to it.

- **Quick scan** authenticates headers and footers, checks the offset table
  and reports duplicate virtual paths, expiry and read errors.
- **Full verification + Duplicate Finder** additionally streams unexpired contents into a discard
  sink and checks every block and the plaintext hash. Both scans run in the
  background, support cancellation and leave containers untouched.
- The report lists leftover temporary files and previews pending move recovery.
  Temporary files are never promoted or deleted by the scanner.
- **Save encrypted inventory** records physical names, combined container size
  and scan time in `.cryptosneaker-inventory` after a clean full scan and confirmation.
  Future scans compare against this snapshot. Intentional moves, expiry and
  deletions can also cause missing entries. Review them before replacing the
  inventory. No missing-file check is possible without a trusted baseline.
  This local snapshot cannot detect rollback of the whole vault.

### Storage and portable diagnostics

- **Duplicate Finder** groups files by original size and verified plaintext
  SHA-256 during the full scan. Expand a group to review virtual paths.
  Expired or damaged files and directory markers are excluded. Nothing is deleted.
- **Vault statistics** shows passed files and folder markers, original bytes
  and savings from compression excluding record headers and tags. Container
  size includes overhead and all measurable .vault files, including expired
  entries. Growth compares this total with the last saved encrypted inventory.
  Older inventories still work for missing files. Save a new inventory after a
  successful full scan to establish a size baseline.
- The unlocked explorer polls the vault volume every three seconds. A warning
  appears at or below 5% of the capacity available to the Windows user, with
  the threshold capped at 10 GiB. This is informational and reserves no space.
- **Preview diagnostic report** shows the exact plain JSON available for export
  to a new file. It contains the app version, scan type, aggregate counts and
  sizes, and low-space status. Unavailable checks use null. It excludes names,
  paths, content hashes, file data and error messages. Review totals before sharing.

### Daily use

- Choose **Built-in explorer** (default), **Read-only drive** or **Work session**
  before unlocking. Drive modes try to mount immediately. If WinFsp is missing,
  the explorer remains available in the chosen mode. Lock to switch modes.
  Read-only mode blocks vault edits and hides expired entries without purging
  them. Pending moves require a writable session first. Login attempt counters
  and the session lock still use disk. External applications can copy data out.
- Unmount to search virtual paths with **Ctrl+F**, pin files or folders and
  filter by **Favorites**. Pins refer to paths and do not follow renames.
  Drag files or folders into the writable explorer to preview counts, bytes
  and path conflicts. Resolve conflicts before importing.
- **Password and keyfile** rewraps the same master key. Supply the current
  keyfile if enabled. Choose a replacement, explicitly remove the requirement
  or leave the replacement blank to retain the current keyfile. Make a fresh
  backup and keep the old credentials for older generations.
- **Secure Notes** supports a basic Markdown preview (headings, bullets and
  quotes). Drafts save after one idle second. **Ctrl+S** saves a version.
  Each note retains ten distinct consecutive checkpoints. Restore any as a
  draft. Notes and pins share an encrypted file, `.cryptosneaker-notes`,
  included in new backups. Keep this file when copying the vault manually.
- Text copied through the app uses the Windows
  [clipboard exclusion format](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats).
  The timer and **Clear now** check the clipboard sequence before clearing.
  Third-party clipboard readers can still see the current text. The separate
  screenshot monitor treats any clipboard image as a possible capture.
- **Accessibility** adjusts zoom and contrast for this run. Use Tab and
  Shift+Tab to move focus and Enter to activate buttons.

### Backup & Restore

1. Unlock the vault and unmount the drive. Open **Backup & Restore**, choose
   **Create backup** and select a parent directory on a separate disk. Each run
   creates an independent `.csbackup` folder. Keep several generations and
   disconnect the disk after verification. The app does not prune old copies.
2. Keep the whole folder together. The encrypted manifest authenticates the
   numbered ciphertext files and the wrapped settings in `settings.json`.
   Restore recreates `.vault-config.json` from those settings. Without the
   matching wrapped keys, the password or recovery code alone cannot open the
   containers. Keep the recovery code and any keyfile separate from the disk.
   Copies retain the credentials and expiry rules from snapshot time.
3. On first launch, at the lock screen or in Explorer, choose the generation
   folder. Enter its password, keyfile and TOTP as applicable, or use its
   recovery code. **Verify** reads the backup without writing and shows the
   last successful test date for that generation. Checks cover file membership,
   ciphertext hashes and decryption of unexpired containers. They cannot detect
   files already missing before backup. Run Vault Doctor against a prior
   inventory to investigate those.
4. **Test Recovery** restores into a fresh temporary directory, checks the
   restored settings and files, then removes the directory. Allow space for a
   full encrypted copy. Only a successful test writes a sealed date record to
   the snapshot. Read-only media can be tested without saving a new date.
5. **Restore to** publishes a new `Restored-…` directory after verification.
   Run `CryptoSneaker.exe "path-to-restored-directory"` and unlock or reset
   with the original recovery code. No files are merged into the live vault.
   A crash can leave an unpublished `.partial` folder. Keep the original
   snapshot and retry in a new directory.

## Build and test

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo doc --no-deps
cargo build --release
python scripts/seal_exe.py target\release\CryptoSneaker.exe
```

The release build produces `target\release\CryptoSneaker.exe`. Run
`scripts/seal_exe.py` after every release build to append the integrity
trailer. Windows ignores this PE overlay, so the sealed executable stays
runnable. The binary uses the `glow` backend of `eframe` and needs no WebView2
or Chromium.

When WinFsp 2.x is installed, `cargo test` also mounts a temporary vault on a
free drive letter and runs a real-drive roundtrip test: create/read/write/
overwrite/append/truncate, Unicode names, multi-block files, directory listing
pagination, rename/replace/delete, persistence across remount, a small Git
workflow (init/commit/branch checkout), normal unmount and forced unmount with
an open file handle. On machines without WinFsp the native mount test is
skipped.

### Release signing (Ed25519)

Release signatures use OpenSSH `ssh-keygen`. Keep the private key outside the
repository and never publish it; publish only the `.pub` file and the detached
`.sig` file.

```powershell
# Once: create a release signing key outside the repository.
python scripts/release_sign.py keygen $env:USERPROFILE\.cryptosneaker\release-signing.key

# After sealing the executable: sign the whole file, including the trailer.
python scripts/release_sign.py sign target\release\CryptoSneaker.exe $env:USERPROFILE\.cryptosneaker\release-signing.key

# Verify with the public key.
python scripts/release_sign.py verify target\release\CryptoSneaker.exe release-signing.key.pub
```

The signature is written to `CryptoSneaker.exe.sig`. No release signing key has
been generated or published by this repository yet.

## Current limits and honest notes

- **Secure deletion is best effort.** Overwriting with zeros before unlinking
  cannot guarantee removal on SSDs with wear levelling, NTFS journals, Volume
  Shadow Copies, backups or cloud sync.
- **Screen protection is not absolute.** It does not stop a camera pointed at
  the screen.
- **Threat monitor warnings are best effort.** Process names can be spoofed,
  tool lists are not exhaustive, and some tools consume `PrintScreen` before
  polling sees it. Copying an ordinary image also triggers the clipboard alarm.
- **Self-hash is tamper evidence, not a signature.** An attacker who patches
  the executable can recompute the trailer. Authenticity relies on the detached
  Ed25519 release signature.
- **TOTP is an application-level second step, not part of the key-encryption
  key.** With a copy of `.vault-config.json`, password guesses can be tested
  offline without TOTP. The recovery code bypasses TOTP by design. A real
  hardware factor would need FIDO2/TPM.
- **Failed-attempt throttling is best effort.** The counter lives in
  `.vault-state.json`, separate from `.vault-config.json`; someone who can
  delete or edit the state file can reset the counter, and copying
  `.vault-config.json` allows attacking the offline password wrap directly.
  Setting the clock far forward can bypass a delay. A corrupt state file is
  ignored by the UI and starts from a clean counter.
- **DPAPI memory protection is not a KDF.** It is an extra layer for idle
  buffers, not a replacement for zeroizing keys on lock.
- **Viewer memory is not perfectly erasable.** Text and texture caches inside
  the GUI and graphics driver cannot be guaranteed to be wiped completely.
- **Exports and drag-and-drop sources.** Exporting decrypts a file to disk.
  Importing a dropped file keeps the original until the user confirms the
  post-import deletion prompt. Import excludes overlapping source and vault
  trees, reparse points and files with multiple hard links. On confirmation,
  each original is checked against its import identity and the fully verified
  container. Comparison, zero overwrite and deletion use the same exclusive
  source handle. Verification failures preserve the source. An I/O error after
  overwriting begins can leave a partially overwritten original. Overwriting
  cannot guarantee erasure on SSDs or remove snapshots and backups.
- **TTL is best effort.** Expired files are rejected by decrypt/export and
  deleted on the next unlock, refresh or access. Nothing runs while the app is
  closed, old backups keep ciphertext, and moving the clock backwards can
  bypass expiry.
- **Mount Drive requires WinFsp.** The native Windows filesystem uses
  `winfsp-x64.dll` loaded dynamically; without WinFsp 2.x installed, only the
  portable vault and Secure Viewer are available. The WinFsp 2.x adapter has
  been validated with real-drive tests on Windows: basic and large file I/O,
  overwrite, truncate, seek, directory pagination, Unicode names, rename and
  replace, delete, Git commit/branch checkout, persistence across remount,
  normal unmount and forced unmount with open handles. Other WinFsp versions
  and other Windows builds are not yet tested.
- **Mount Drive is an MVP filesystem.** It supports files/directories, range
  reads, writes, truncate, rename, delete, directory listing and debounced
  atomic persistence. Paths are case-insensitive and normalized to the stored
  parent casing. It returns a per-mount default security descriptor owned by
  the current user (full control for the current user, SYSTEM and
  Administrators), not real per-file Windows ACLs; `SetSecurity` is ignored.
  Reparse points, named streams, extended attributes and true byte-range
  Windows file locking are not implemented. Writes and renames load affected
  file plaintext into RAM for rewriting; the whole dirty cache is zeroized on
  unmount/lock. Expired entries are skipped/removed on mount.
- **Mounted-drive data is visible to other local processes** running as the
  same user while the drive is mounted; that is the purpose of Work Session.
  Capture protection applies to the CryptoSneaker window, not to external
  editors opened on the mounted drive.
- **No external audit, no Authenticode and no automatic updater yet.**
- **Process mitigations are available but not applied automatically** in the
  GUI entry point.

## License

Licensed under the Apache License, Version 2.0 (`LICENSE-APACHE`, SPDX: `Apache-2.0`).
