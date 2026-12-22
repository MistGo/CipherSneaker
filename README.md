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
| 2 | `src/crypto.rs`, block-based `src/vault_format.rs` | Done |
| 3 | `src/auth.rs` (envelope keys, optional TOTP, recovery, attempt throttling) and `src/win_security.rs` | Done |
| 4 | `src/app.rs`, `src/ui.rs`, `src/main.rs`, Secure Viewer | Done (MVP) |
| 5 | Mount Drive from scratch | Postponed to the end |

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
- A background monitor polls every 1.5 seconds. It checks `PrintScreen`, the
  clipboard for image formats (`CF_BITMAP`, `CF_DIB`, `CF_DIBV5`, `PNG`) and
  running processes split into categories:
  - **dangerous** — dedicated capture/recording tools, reported whenever
    running;
  - **medium** — built-in Windows capture components, reported only when they
    own a visible, non-cloaked top-level window;
  - **harmless** — everything else.
  On a detected screenshot attempt the clipboard is cleared and the UI hides
  open content until **Show again**.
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
├── LICENSE-APACHE / LICENSE-MIT
├── src/
│   ├── lib.rs             # library root
│   ├── crypto.rs          # Argon2id, HKDF, XChaCha20-Poly1305, keys
│   ├── vault_format.rs    # block container, range reads, file helpers, secure delete
│   ├── auth.rs            # wrapped keys, optional TOTP, recovery, throttling
│   ├── win_security.rs    # capture protection, monitor, DPAPI, VirtualLock, idle helpers
│   ├── integrity.rs       # startup SHA-256 self-check via appended trailer
│   ├── app.rs             # application state and workflows
│   ├── ui.rs              # egui interface and Secure Viewer
│   └── main.rs            # eframe entry point
├── scripts/
│   ├── seal_exe.py        # appends the integrity trailer after a release build
│   └── release_sign.py    # Ed25519 keygen/sign/verify via OpenSSH ssh-keygen
└── tests/
    ├── auth.rs
    ├── crypto.rs
    └── vault_format.rs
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
- **Vault Explorer** ? lists valid `.vault` entries with virtual relative
  path, real size, MIME type and creation time. Supports drag-and-drop of files
  and whole folders (recursive import with directory markers, so empty folders
  survive), optional per-import compression toggle with saved-bytes advice, an
  optional per-import TTL in days, open in viewer, export of individual files
  or whole directory trees (decrypt to disk, with AEAD and SHA-256
  verification), best-effort zero-overwrite delete (deleting a directory marker
  removes all containers under that virtual path) and TOTP enable/disable
  controls. A periodic refresh deletes expired containers on a best-effort
  basis, and an expired file closes itself in the viewer. Mount Drive is not
  part of the MVP.
- **Secure Viewer** — PNG, JPEG, WebP, text/source files and PDF (first 50 pages
  rendered in RAM). Text is not selectable, clipboard is cleared on open, and a
  screenshot alarm hides content until **Show again**.
- **Executable integrity check** — verifies the SHA-256 stored in an appended
  40-byte trailer (`CSH25601` + digest). A mismatch blocks the UI.

On lock, the application drops all in-memory plaintext views and caches before
erasing the master key. The clipboard is cleared and copied recovery codes are
scheduled to clear after 30 seconds. A future Mount Drive implementation must
unmount and wipe its caches at the same point, before the key is dropped.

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
  Encrypting a dropped file does not remove the original plaintext file.
- **TTL is best effort.** Expired files are rejected by decrypt/export and
  deleted on the next unlock, refresh or access. Nothing runs while the app is
  closed, old backups keep ciphertext, and moving the clock backwards can
  bypass expiry.
- **Secure deletion on SSDs is not guaranteed.** Overwriting logical file bytes
  cannot force NAND wear-levelling/FTL blocks to be erased. The same warning
  applies if original files are deleted after import.
- **No Mount Drive in the MVP.** The old WebDAV prototype was removed. A new
  Mount Drive will be built on the block format at the end of the roadmap.
- **No external audit, no Authenticode and no automatic updater yet.**
- **Process mitigations are available but not applied automatically** in the
  GUI entry point.

## License

Licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE`);
- MIT license (`LICENSE-MIT`);

at your option.
