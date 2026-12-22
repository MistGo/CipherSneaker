# CryptoSneaker

CryptoSneaker is a portable encrypted vault for Windows 10/11. It keeps your files in encrypted `.vault` containers, shows their real names and details only after you unlock the vault, and lets you read them without saving decrypted copies to disk.

The application is a single portable `CryptoSneaker.exe`. It does not need a browser engine, WebView2 or Chromium.

## Project status

| Stage | Content | Status |
|---|---|---|
| 0 | Git repository setup | Done |
| 1 | `Cargo.toml`, project layout, `.gitignore` | Done |
| 2 | `src/crypto.rs`, `src/vault_format.rs`, tests | Done |
| 3 | `src/auth.rs` (vault settings, envelope keys, TOTP, recovery, entropy) and `src/win_security.rs` (Windows protection and monitoring) | Done |
| 4 | `src/mount.rs` (WebDAV work session), `src/app.rs`, `src/ui.rs`, `src/main.rs` | Implemented; remaining gap: native WinFsp mounting (WinFsp is detected, WebDAV fallback is used) |

## Two ways to use your files

CryptoSneaker offers two different work modes. They are made for different tasks.

| | **Secure Viewer** | **Mount Drive (`Z:\`)** |
|---|---|---|
| **What it is for** | Reading a secret file inside CryptoSneaker | Editing projects and documents in your usual programs (IDE, Git, Office) |
| **Where the file is shown** | Inside the CryptoSneaker window only | In other programs, as normal files on drive `Z:\` |
| **Screen-capture protection** | Yes. Windows hides the CryptoSneaker window from screenshots and screen recorders (`WDA_EXCLUDEFROMCAPTURE`) | No. Other programs draw their own windows, and CryptoSneaker cannot hide them from screenshots, recording, or streaming |
| **Copying text** | Blocked. The clipboard is cleared when a document opens | Normal behavior of the program you use |
| **Plaintext on your disk** | CryptoSneaker does not write decrypted data to disk. Exporting a file does create a plaintext copy | CryptoSneaker keeps decrypted data in RAM only. The programs you use may still make their own local caches, recent-file lists, swap files, or crash recovery files outside `Z:\` |
| **Best for** | Passwords, keys, private notes, scans, contracts you only need to read | Source code, repositories, Office documents you need to change |

**Simple rule:** use **Secure Viewer** when you want the window itself to be hidden from screen capture. Use **Mount Drive** when you need to work in a real editor. Mount Drive protects files at rest, not the screen of other programs.

Inside Secure Viewer, if CryptoSneaker sees a screenshot attempt (for example, `PrintScreen` or a bitmap in the clipboard), it clears the clipboard, shows a red alarm, and hides the open document until you press **Show again**. This cannot stop a phone camera.

## Work Session (Mount Drive)

The Work Session mode mounts the unlocked vault as a drive letter, `Z:\` by default. From the point of view of your IDE, Git, or Office, the files behave like ordinary files. CryptoSneaker decrypts them when they are opened and encrypts them again when they are saved.

### Automatic engine choice

When you click **Mount Drive**, CryptoSneaker picks one of two engines:

1. **WinFsp (native, faster).** CryptoSneaker checks whether WinFsp is installed by trying to load `winfsp-x64.dll` at runtime with `libloading`. If the DLL is present, CryptoSneaker uses a native WinFsp virtual disk. This is the fastest option and works well with large repositories.
2. **Local WebDAV (built in, no admin rights needed).** If WinFsp is not installed, CryptoSneaker starts a small WebDAV server inside the application. It listens only on `127.0.0.1` on a random port, under a random secret path:

   ```text
   http://127.0.0.1:<port>/<random_token>/
   ```

   CryptoSneaker then asks Windows to connect that address as a network drive using `WNetAddConnection2W`. This mode is meant for a USB stick on another computer where you cannot install drivers. If Windows refuses the connection (for example, the WebClient service is disabled), CryptoSneaker shows a clear error and does not mount anything.

### Implementation status

`src/mount.rs` now implements the loopback WebDAV engine, the Windows drive connection (`WNetAddConnection2W` / `WNetCancelConnection2W`), the debounced persistence worker and the encrypted folder index `.cryptosneaker-tree.index`. The index is itself a regular `.vault` container; it maps paths such as `src/main.rs` to opaque `.vault` files so Git repositories and nested folders work. Flat `.vault` files created by the explorer appear at the drive root automatically.

`probe_winfsp()` checks for `winfsp-x64.dll` with `libloading`, but the native WinFsp callback table is not implemented yet. Mounting therefore currently uses the WebDAV engine even when WinFsp is detected, and the mount info reports `winfsp_detected`. The UI will show the active engine and this limitation honestly.

### Speed and memory safety

- **Metadata tree cache.** The list of folders and file details is kept in RAM. Browsing a large project does not re-read every `.vault` header.
- **Open-file cache.** Files that editors and Git are using right now are kept decrypted in RAM for fast access.
- **Zeroize on clear.** Every cache buffer is wrapped in `zeroize` types and wiped when the drive is unmounted, when the session locks, or when an entry is evicted.
- **Debounced writes (about 300 ms).** Editors and Git often write a file several times in a row. CryptoSneaker waits about 300 ms after the last write before re-encrypting and committing the file. This removes disk and CPU stalls.
- **Normal unmount.** A normal "Unmount" flushes pending writes first, then stops the engine and wipes the caches. The vault stays unlocked.
- **Forced unmount.** Panic Lock, minimizing the window, and the five-minute idle lock do not wait for pending writes. Unsaved changes that were still in the 300 ms buffer are discarded.

### Lock order (important)

When the vault locks for any reason, CryptoSneaker must clean up in this exact order:

1. **Stop new file operations.** The engine rejects new reads and writes and cancels pending debounced writes.
2. **Force-unmount the virtual drive.** For WebDAV, call `WNetCancelConnection2W` with force disconnect. For WinFsp, stop the WinFsp file system and wait until active callbacks finish.
3. **Wipe RAM caches.** Zeroize the metadata tree cache, the open-file cache, and any temporary plaintext buffers.
4. **Only now wipe `vault_master_key`.** Clear the master key and all keys derived from it.
5. **Show the Lock Screen.**

The virtual drive and all decrypted caches must be gone **before** `vault_master_key` is erased. This order prevents a mounted drive from keeping encrypted data readable after the application has "forgotten" the key, and it makes sure no file handle outlives the key that protects it.

### Why this order matters

If the key were erased first, file operations that are still in flight could fail in the middle of a write or could try to use a half-erased key. If the drive were left mounted, Windows or another program could keep reading files after the UI says "Locked". Cleaning up in the order above closes both gaps.

## How the vault protects your files

CryptoSneaker uses the envelope key model, a standard way to manage encryption keys:

1. When the vault is created, CryptoSneaker generates a random **vault master key** (32 bytes).
2. Your **master password** is turned into a password key with **Argon2id** (RFC 9106). Default cost: 64 MiB of memory, 3 passes, 4 lanes.
3. If an optional **key file** (`master.key`, 64 random bytes) is enabled, the password key is mixed with it using HKDF-SHA256.
4. The vault master key is stored in the vault settings, encrypted ("wrapped") by that password key. A second independent wrap is made with a **24-character recovery code**, so you can recover access, set a new password, and enroll a new authenticator if you lose your password or key file.
5. Two-factor authentication uses **TOTP** (RFC 6238): 30-second steps, 6 digits, plus or minus one step of clock tolerance. The TOTP secret is stored encrypted.
6. Each `.vault` file has its own random salt. Two separate keys are derived from the vault master key and that salt with **HKDF-SHA256** (RFC 5869): a `header_key` and a `body_key`.
7. The file header is JSON, encrypted with **XChaCha20-Poly1305**. The plaintext body is first compressed as a **Zstandard** frame, then encrypted in 64 KiB chunks with the **STREAM** construction (`EncryptorBE32` / `DecryptorBE32`), which detects reordered chunks, removed chunks, and appended bytes.

Keys and decrypted buffers are wiped from memory with `zeroize`. Keys never appear in `Debug` output or logs.

### Vault settings and recovery

The vault settings live in `.vault-config.json` inside the vault folder. The file contains only wrapped keys and public parameters: the Argon2id salt and cost, whether a key file is required, the password-wrapped master key, the recovery-wrapped master key and the encrypted TOTP secret. It never contains the password, the key file, the master key, the recovery code or the TOTP secret in plaintext.

- **Key file.** `master.key` is exactly 64 random bytes. It is written only to a new file and is never overwritten. If the key file is lost, the password alone cannot unlock the vault; the recovery code still can.
- **First setup.** The wizard has three separate steps: entropy, password/key file, and authenticator/recovery. Setup cannot be saved before the first 6-digit TOTP code is confirmed and the user confirms that the recovery code was saved. The recovery code is masked by default; it can be revealed for 30 seconds, copied with automatic clipboard clearing, or saved as a plaintext TXT file (with an explicit warning).
- **Recovery reset.** A valid recovery code unwraps the master key. CryptoSneaker can then set a new password, enroll a new authenticator and issue a new recovery code. The files do not need to be encrypted again because the master key stays the same. The old password, old authenticator and old recovery code stop working after the new settings are saved.
- **Password change.** While unlocked, changing the password or key file rewrites only the password wrap. TOTP and the recovery code stay valid.
- **Setup entropy.** The wizard asks for at least 512 meaningful pointer movements, visits to at least 11 of 12 canvas zones, and at least 36 direction reversals. Movement inside one small area stalls the weighted progress well below 100%. Coordinates and nanosecond timestamps are hashed with SHA-256 and mixed through HKDF with fresh OS randomness to derive a setup seed.

## Windows protection

Stage 3 adds the Windows-only `win_security` module:

- `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the CryptoSneaker window from Windows screenshots and screen recording.
- A background monitor polls every 1.5 seconds. It checks `PrintScreen`, the clipboard for `CF_BITMAP`, `CF_DIB`, `CF_DIBV5` and `PNG` images, and running processes split into categories:
  - **dangerous** — dedicated capture/recording tools (OBS, ShareX, Lightshot, Greenshot, Bandicam, Snagit, Loom, etc.), reported whenever running;
  - **medium** — built-in Windows capture components (`SnippingTool.exe`, `ScreenClippingHost.exe`, `GameBar.exe`, etc.), reported only when they own a visible, non-cloaked top-level window (background resident `SnippingTool.exe` is harmless);
  - **harmless** — everything else.
  When the monitor finds a screenshot attempt, it clears the clipboard and sends an alarm event to the UI.
- `CryptProtectMemory` / `CryptUnprotectMemory` encrypt and decrypt in-memory buffers with DPAPI in the current logon session.
- `LockedBuffer` keeps decrypted data in page-aligned memory pinned with `VirtualLock` and wipes it on drop.
- `SetProcessMitigationPolicy` disables dynamic code generation and legacy extension points for the CryptoSneaker process.
- Helpers report idle time (`GetLastInputInfo`) and detect a minimized window (`IsIconic`).

Windows does not provide a supported mitigation policy that forbids debugger attachment or same-user memory dumps. The mitigation calls above reduce the attack surface, but they are not an anti-debug guarantee.

## The `.vault` file format (version 2)

All numbers are big-endian.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic bytes: `VAULT\0\x02\0` (Zstandard body); `VAULT\0\x01\0` is the legacy uncompressed body |
| 8 | 16 | Random file salt for HKDF |
| 24 | 24 | Nonce for the encrypted header |
| 48 | 19 | Base nonce for body STREAM encryption |
| 67 | 2 | `u16` header length `N` (encrypted header, including the 16-byte tag) |
| 69 | `N` | Encrypted header (JSON + 16-byte Poly1305 tag) |
| 69 + `N` | ... | Body chunks: `[u32 length] + [ciphertext + 16-byte tag]` |

- In version 2, the decrypted STREAM body is one Zstandard frame that expands to the original file. Files that do not compress (for example JPEG, PNG or ZIP) grow only by the small Zstandard frame header.
- Decompression is streaming and stops with `SizeMismatch` if the output would exceed `original_size` from the authenticated header.
- Version 1 containers (raw STREAM body without compression) are still readable. New files are always written as version 2.
- `Chunk Length` includes the tag, so valid values are `16..=65552`.
- An empty file is one final chunk that contains an empty Zstandard frame (still a valid 16-byte-or-longer AEAD chunk).
- The header uses bytes `0..67` of the prefix as associated data (AAD).
- Each body chunk uses the 69-byte prefix plus the encrypted header as AAD. This ties a body to its own header and stops files from being spliced together.
- To list files, CryptoSneaker reads and checks only the prefix and encrypted header. It never reads the body.
- The original file name is stored only inside the encrypted header. The `.vault` file name on disk is an opaque identifier.
- A new `.vault` file is written to a temporary file, flushed with `sync_all`, and only then renamed. A half-written file never appears under its final name.

## Project layout

```text
CryptoSneaker/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── STANDARDS.md
├── AGENTS.md
├── src/
│   ├── lib.rs             # library root (done)
│   ├── crypto.rs          # Argon2id, HKDF, XChaCha20-Poly1305, keys (done)
│   ├── vault_format.rs    # .vault format, STREAM, file helpers, secure delete (done)
│   ├── auth.rs            # vault settings, wrapped keys, TOTP, recovery, entropy (done)
│   ├── win_security.rs    # capture protection, monitor, DPAPI, VirtualLock, idle helpers (done)
│   ├── integrity.rs       # startup SHA-256 self-check via appended trailer (done)
│   ├── mount.rs           # WebDAV work session, index, caches, debounce, WNet mapping (done); native WinFsp callbacks pending
│   ├── app.rs             # application state, workflows, locking order (done)
│   ├── ui.rs              # egui: security bar, setup wizard, lock, explorer, Secure Viewer (done)
│   └── main.rs            # eframe entry point for CryptoSneaker.exe (done)
├── scripts/
│   └── seal_exe.py        # appends the integrity trailer after a release build
└── tests/
    ├── auth.rs
    ├── crypto.rs
    └── vault_format.rs
```

## Desktop application

`CryptoSneaker.exe` starts in the current working directory (or in the folder passed as the first command-line argument). It contains:

- **Security Status Bar** at the top of every screen: green when capture protection is active and nothing suspicious is found, yellow when dangerous capture software is running or a Windows capture component has a visible window, red when `PrintScreen` or a clipboard image is detected. Executable integrity status is shown below the bar. **Panic Lock** is available once a vault exists; during setup it is hidden because there is nothing to lock yet.
- **Setup Wizard** with three separate steps and an explicit percentage:
  1. **Entropy** — normalized pointer movements over a 4×3 zone grid; progress is 50% events, 30% zone coverage, 20% direction reversals (512 events, 11/12 zones, 36 reversals). The `Next` button unlocks at 100%.
  2. **Password & key file** — sanitised password inputs, length counter, Caps Lock and keyboard-layout warnings, outer-whitespace rejection, show/hide toggles, optional `master.key`.
  3. **Authenticator & recovery** — TOTP QR code, manual secret, hidden recovery code (Reveal 30 s / Copy with 30 s clipboard auto-clear / Save as TXT), mandatory "I saved the recovery code" checkbox, and first TOTP code confirmation. If a screenshot alarm fires on this step, QR, manual secret and recovery code are hidden until **Show again**.
- **Lock Screen**: master password with Caps Lock / keyboard-layout warnings and show/hide toggle, key file picker when enabled, TOTP code, and a recovery flow that enrolls a new authenticator and recovery code. Leading/trailing whitespace is rejected for new passwords; on unlock the exact password is tried first, then its trimmed variant as a fallback. It locks on Panic Lock, when the window is minimized, and after five minutes of system-wide idle time.
- **Vault Explorer**: shows only valid `.vault` files with decrypted name, real size, MIME type and creation time. Supports drag-and-drop encryption, open in viewer, export (decrypt to disk), best-effort zero-overwrite delete, and Mount/Unmount Drive.
- **Secure Viewer**: PNG, JPEG, WebP, text/source files and PDF (first 50 pages rendered in RAM by `hayro`). Text is not selectable, the clipboard is cleared on open, and a screenshot alarm hides content until **Show again**.
- **Executable integrity check**: at startup CryptoSneaker verifies the SHA-256 hash stored in an appended 40-byte trailer (`CSH25601` + digest). A valid seal is shown as green; an unsealed development build gets a yellow warning; a hash mismatch blocks the UI with a red tampering screen.

On lock, the application calls `lock_session`: the mounted drive is force-unmounted and all mount caches are wiped first, and only then is the master key erased. The clipboard is also cleared and copied recovery codes are scheduled to be cleared after 30 seconds.

## Build and test

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo doc --no-deps
cargo build --release
python scripts/seal_exe.py target\release\CryptoSneaker.exe
```

The release build produces `target\release\CryptoSneaker.exe`. Run `scripts/seal_exe.py` after every release build to append the integrity trailer (Windows ignores this PE overlay, so the sealed executable stays runnable). Without the trailer the UI shows a yellow "not sealed" warning; with a modified protected prefix it refuses to unlock anything. The binary uses the `glow` backend of `eframe`, so it does not need WebView2 or Chromium.

Mount engine dependencies in use:

- `libloading` 0.9.1 for loading `winfsp-x64.dll` at runtime.
- `dav-server` 0.12.1 with a custom in-memory file system, served over loopback HTTP by `hyper` and `tokio`.
- `hyper`, `hyper-util`, `tokio`, `bytes` and `futures-util` for the local WebDAV server.
- Windows `WNetAddConnection2W` and `WNetCancelConnection2W` from `Win32_NetworkManagement_WNet` for mapping and removing the network drive.

UI dependencies in use: `eframe` 0.38.1 (glow backend), `raw-window-handle` 0.6, `image` 0.25.10 (`png`, `jpeg`, `webp`), `hayro` 0.10.0 and `rfd` 0.18.0.

## Current limits and honest notes

- **Secure deletion is best effort.** Overwriting a file with zeros before deleting it cannot guarantee that old data is gone on SSDs with wear leveling, NTFS journals, Volume Shadow Copies, backups, or cloud sync.
- **Screen protection is not absolute.** `WDA_EXCLUDEFROMCAPTURE` hides the CryptoSneaker window from software capture. It does not stop a camera pointed at the screen.
- **Threat monitor warnings are best effort.** Process names can be spoofed, the capture-tool lists are not exhaustive, and some tools consume `PrintScreen` before polling sees it. Background `SnippingTool.exe` / `ScreenClippingHost.exe` processes without a visible window are intentionally ignored to avoid permanent false warnings; visible capture windows and dangerous tools are reported. Clipboard image detection is the fallback for missed shortcuts. Copying any ordinary image also triggers the alarm and clears the clipboard.
- **Self-hash is tamper evidence, not a signature.** The appended SHA-256 trailer detects accidental corruption and casual hex edits, and the UI refuses to run when it does not match. An attacker who patches the executable can recompute and append a new trailer. Strong authenticity requires Authenticode code signing or an Ed25519 signature with a private key that is never shipped with the binary.
- **DPAPI memory protection is not a KDF.** `CryptProtectMemory` ties protection to the current logon session; it is an extra layer for idle buffers, not a replacement for zeroizing keys on lock.
- **Mount Drive does not protect other windows.** An editor on `Z:\` draws its own window, and Windows capture protection for CryptoSneaker does not cover it.
- **External programs may write plaintext elsewhere.** CryptoSneaker keeps decrypted data in RAM, but Office, IDEs, and Git can create their own local caches, logs, swap files, or crash dumps on the physical disk.
- **Viewer memory is not perfectly erasable.** CryptoSneaker wipes its own buffers, but text and texture caches inside the GUI and graphics driver cannot be guaranteed to be wiped completely.
- **Exports and drag-and-drop sources.** Exporting decrypts a file to disk. Encrypting a dropped file does not remove the original plaintext file.
- **Native WinFsp engine is not implemented yet.** `probe_winfsp()` detects `winfsp-x64.dll`, but mounting always uses the WebDAV engine for now. The UI shows the active engine and whether WinFsp was detected.
- **WebDAV drive mapping depends on Windows.** `WNetAddConnection2W` needs the Windows WebClient service and permission to assign a drive letter. If Windows refuses, the explorer shows an error and leaves the vault unmounted. Local WebDAV operations are covered by tests; actual drive-letter mapping has not been verified on a machine with WebClient enabled.
- **Process mitigations are available but not applied automatically in the GUI entry point.** Blocking dynamic code generation can conflict with graphics drivers, so `apply_process_mitigations()` is kept as an explicit hardening helper.
