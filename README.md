# NullView

NullView is a portable encrypted vault for Windows 10/11. It keeps your files in encrypted `.vault` containers, shows their real names and details only after you unlock the vault, and lets you read them without saving decrypted copies to disk.

The final application will be a single `.exe` file. It does not need a browser engine or a web view.

## Project status

| Stage | Content | Status |
|---|---|---|
| 0 | Git repository setup | Done |
| 1 | `Cargo.toml`, project layout, `.gitignore` | Done |
| 2 | `src/crypto.rs`, `src/vault_format.rs`, tests | Done |
| 3 | `src/auth.rs` (vault settings, envelope keys, TOTP, recovery, entropy) and `src/win_security.rs` (Windows protection and monitoring) | Done |
| 4 | `src/mount.rs` (WinFsp / WebDAV work session), `src/app.rs`, `src/ui.rs`, `src/main.rs` | In progress: WebDAV mount engine is implemented; native WinFsp mounting, app state, UI and `.exe` remain |

## Two ways to use your files

NullView will offer two different work modes. They are made for different tasks.

| | **Secure Viewer** | **Mount Drive (`Z:\`)** |
|---|---|---|
| **What it is for** | Reading a secret file inside NullView | Editing projects and documents in your usual programs (IDE, Git, Office) |
| **Where the file is shown** | Inside the NullView window only | In other programs, as normal files on drive `Z:\` |
| **Screen-capture protection** | Yes. Windows hides the NullView window from screenshots and screen recorders (`WDA_EXCLUDEFROMCAPTURE`) | No. Other programs draw their own windows, and NullView cannot hide them from screenshots, recording, or streaming |
| **Copying text** | Blocked. The clipboard is cleared when a document opens | Normal behavior of the program you use |
| **Plaintext on your disk** | NullView does not write decrypted data to disk. Exporting a file does create a plaintext copy | NullView keeps decrypted data in RAM only. The programs you use may still make their own local caches, recent-file lists, swap files, or crash recovery files outside `Z:\` |
| **Best for** | Passwords, keys, private notes, scans, contracts you only need to read | Source code, repositories, Office documents you need to change |

**Simple rule:** use **Secure Viewer** when you want the window itself to be hidden from screen capture. Use **Mount Drive** when you need to work in a real editor. Mount Drive protects files at rest, not the screen of other programs.

Inside Secure Viewer, if NullView sees a screenshot attempt (for example, `PrintScreen` or a bitmap in the clipboard), it clears the clipboard, shows a red alarm, and hides the open document until you press **Show again**. This cannot stop a phone camera.

## Work Session (Mount Drive)

The Work Session mode mounts the unlocked vault as a drive letter, `Z:\` by default. From the point of view of your IDE, Git, or Office, the files behave like ordinary files. NullView decrypts them when they are opened and encrypts them again when they are saved.

### Automatic engine choice

When you click **Mount Drive**, NullView picks one of two engines:

1. **WinFsp (native, faster).** NullView checks whether WinFsp is installed by trying to load `winfsp-x64.dll` at runtime with `libloading`. If the DLL is present, NullView uses a native WinFsp virtual disk. This is the fastest option and works well with large repositories.
2. **Local WebDAV (built in, no admin rights needed).** If WinFsp is not installed, NullView starts a small WebDAV server inside the application. It listens only on `127.0.0.1` on a random port, under a random secret path:

   ```text
   http://127.0.0.1:<port>/<random_token>/
   ```

   NullView then asks Windows to connect that address as a network drive using `WNetAddConnection2W`. This mode is meant for a USB stick on another computer where you cannot install drivers. If Windows refuses the connection (for example, the WebClient service is disabled), NullView shows a clear error and does not mount anything.

### Implementation status

`src/mount.rs` now implements the loopback WebDAV engine, the Windows drive connection (`WNetAddConnection2W` / `WNetCancelConnection2W`), the debounced persistence worker and the encrypted folder index `.nullview-tree.index`. The index is itself a regular `.vault` container; it maps paths such as `src/main.rs` to opaque `.vault` files so Git repositories and nested folders work. Flat `.vault` files created by the explorer appear at the drive root automatically.

`probe_winfsp()` checks for `winfsp-x64.dll` with `libloading`, but the native WinFsp callback table is not implemented yet. Mounting therefore currently uses the WebDAV engine even when WinFsp is detected, and the mount info reports `winfsp_detected`. The UI will show the active engine and this limitation honestly.

### Speed and memory safety

- **Metadata tree cache.** The list of folders and file details is kept in RAM. Browsing a large project does not re-read every `.vault` header.
- **Open-file cache.** Files that editors and Git are using right now are kept decrypted in RAM for fast access.
- **Zeroize on clear.** Every cache buffer is wrapped in `zeroize` types and wiped when the drive is unmounted, when the session locks, or when an entry is evicted.
- **Debounced writes (about 300 ms).** Editors and Git often write a file several times in a row. NullView waits about 300 ms after the last write before re-encrypting and committing the file. This removes disk and CPU stalls.
- **Normal unmount.** A normal "Unmount" flushes pending writes first, then stops the engine and wipes the caches. The vault stays unlocked.
- **Forced unmount.** Panic Lock, minimizing the window, and the five-minute idle lock do not wait for pending writes. Unsaved changes that were still in the 300 ms buffer are discarded.

### Lock order (important)

When the vault locks for any reason, NullView must clean up in this exact order:

1. **Stop new file operations.** The engine rejects new reads and writes and cancels pending debounced writes.
2. **Force-unmount the virtual drive.** For WebDAV, call `WNetCancelConnection2W` with force disconnect. For WinFsp, stop the WinFsp file system and wait until active callbacks finish.
3. **Wipe RAM caches.** Zeroize the metadata tree cache, the open-file cache, and any temporary plaintext buffers.
4. **Only now wipe `vault_master_key`.** Clear the master key and all keys derived from it.
5. **Show the Lock Screen.**

The virtual drive and all decrypted caches must be gone **before** `vault_master_key` is erased. This order prevents a mounted drive from keeping encrypted data readable after the application has "forgotten" the key, and it makes sure no file handle outlives the key that protects it.

### Why this order matters

If the key were erased first, file operations that are still in flight could fail in the middle of a write or could try to use a half-erased key. If the drive were left mounted, Windows or another program could keep reading files after the UI says "Locked". Cleaning up in the order above closes both gaps.

## How the vault protects your files

NullView uses the envelope key model, a standard way to manage encryption keys:

1. When the vault is created, NullView generates a random **vault master key** (32 bytes).
2. Your **master password** is turned into a password key with **Argon2id** (RFC 9106). Default cost: 64 MiB of memory, 3 passes, 4 lanes.
3. If an optional **key file** (`master.key`, 64 random bytes) is enabled, the password key is mixed with it using HKDF-SHA256.
4. The vault master key is stored in the vault settings, encrypted ("wrapped") by that password key. A second independent wrap is made with a **24-character recovery code**, so you can recover access, set a new password, and enroll a new authenticator if you lose your password or key file.
5. Two-factor authentication uses **TOTP** (RFC 6238): 30-second steps, 6 digits, plus or minus one step of clock tolerance. The TOTP secret is stored encrypted.
6. Each `.vault` file has its own random salt. Two separate keys are derived from the vault master key and that salt with **HKDF-SHA256** (RFC 5869): a `header_key` and a `body_key`.
7. The file header is JSON, encrypted with **XChaCha20-Poly1305**. The file body is encrypted in 64 KiB chunks with the **STREAM** construction (`EncryptorBE32` / `DecryptorBE32`), which detects reordered chunks, removed chunks, and appended bytes.

Keys and decrypted buffers are wiped from memory with `zeroize`. Keys never appear in `Debug` output or logs.

### Vault settings and recovery

The vault settings live in `.vault-config.json` inside the vault folder. The file contains only wrapped keys and public parameters: the Argon2id salt and cost, whether a key file is required, the password-wrapped master key, the recovery-wrapped master key and the encrypted TOTP secret. It never contains the password, the key file, the master key, the recovery code or the TOTP secret in plaintext.

- **Key file.** `master.key` is exactly 64 random bytes. It is written only to a new file and is never overwritten. If the key file is lost, the password alone cannot unlock the vault; the recovery code still can.
- **First setup.** Setup cannot be saved before the first 6-digit TOTP code is confirmed. The QR code and the recovery code are shown once during setup.
- **Recovery reset.** A valid recovery code unwraps the master key. NullView can then set a new password, enroll a new authenticator and issue a new recovery code. The files do not need to be encrypted again because the master key stays the same. The old password, old authenticator and old recovery code stop working after the new settings are saved.
- **Password change.** While unlocked, changing the password or key file rewrites only the password wrap. TOTP and the recovery code stay valid.
- **Setup entropy.** The wizard asks for at least 256 pointer movements. Coordinates and nanosecond timestamps are hashed with SHA-256 and mixed through HKDF with fresh OS randomness to derive a setup seed.

## Windows protection

Stage 3 adds the Windows-only `win_security` module:

- `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the NullView window from Windows screenshots and screen recording.
- A background monitor polls every 1.5 seconds. It checks running processes for known capture tools, checks `PrintScreen`, and checks the clipboard for `CF_BITMAP`, `CF_DIB`, `CF_DIBV5` and `PNG` images. When it finds a screenshot attempt, it clears the clipboard and sends an alarm event to the UI.
- `CryptProtectMemory` / `CryptUnprotectMemory` encrypt and decrypt in-memory buffers with DPAPI in the current logon session.
- `LockedBuffer` keeps decrypted data in page-aligned memory pinned with `VirtualLock` and wipes it on drop.
- `SetProcessMitigationPolicy` disables dynamic code generation and legacy extension points for the NullView process.
- Helpers report idle time (`GetLastInputInfo`) and detect a minimized window (`IsIconic`).

Windows does not provide a supported mitigation policy that forbids debugger attachment or same-user memory dumps. The mitigation calls above reduce the attack surface, but they are not an anti-debug guarantee.

## The `.vault` file format (version 1)

All numbers are big-endian.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic bytes: `VAULT\0\x01\0` |
| 8 | 16 | Random file salt for HKDF |
| 24 | 24 | Nonce for the encrypted header |
| 48 | 19 | Base nonce for body STREAM encryption |
| 67 | 2 | `u16` header length `N` (encrypted header, including the 16-byte tag) |
| 69 | `N` | Encrypted header (JSON + 16-byte Poly1305 tag) |
| 69 + `N` | ... | Body chunks: `[u32 length] + [ciphertext + 16-byte tag]` |

- `Chunk Length` includes the tag, so valid values are `16..=65552`.
- An empty file is one final chunk that contains only the 16-byte tag.
- The header uses bytes `0..67` of the prefix as associated data (AAD).
- Each body chunk uses the 69-byte prefix plus the encrypted header as AAD. This ties a body to its own header and stops files from being spliced together.
- To list files, NullView reads and checks only the prefix and encrypted header. It never reads the body.
- The original file name is stored only inside the encrypted header. The `.vault` file name on disk is an opaque identifier.
- A new `.vault` file is written to a temporary file, flushed with `sync_all`, and only then renamed. A half-written file never appears under its final name.

## Project layout

```text
nullview/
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
│   ├── mount.rs           # WebDAV work session, index, caches, debounce, WNet mapping (done); native WinFsp callbacks pending
│   ├── app.rs             # application state, locking order, background jobs (planned)
│   ├── ui.rs              # egui screens and Secure Viewer (planned)
│   └── main.rs            # eframe entry point, single .exe build (planned)
└── tests/
    ├── auth.rs
    ├── crypto.rs
    └── vault_format.rs
```

## Build and test

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo doc --no-deps
```

Stages 2–3 are a library only: there is no `.exe` yet. Dependencies for stage 4 are listed in `Cargo.toml` comments and are added together with the code that uses them, because Rust 1.100 warns about unused dependencies.

Mount engine dependencies now in use:

- `libloading` 0.9.1 for loading `winfsp-x64.dll` at runtime.
- `dav-server` 0.12.1 with a custom in-memory file system, served over loopback HTTP by `hyper` and `tokio`.
- `hyper`, `hyper-util`, `tokio`, `bytes` and `futures-util` for the local WebDAV server.
- Windows `WNetAddConnection2W` and `WNetCancelConnection2W` from `Win32_NetworkManagement_WNet` for mapping and removing the network drive.

UI dependencies for the remaining stage 4 work: `eframe` 0.38.1 (glow backend), `image` 0.25.10 (`png`, `jpeg`, `webp`), `hayro` 0.10.0 and `rfd` 0.18.0.

## Current limits and honest notes

- **Secure deletion is best effort.** Overwriting a file with zeros before deleting it cannot guarantee that old data is gone on SSDs with wear leveling, NTFS journals, Volume Shadow Copies, backups, or cloud sync.
- **Screen protection is not absolute.** `WDA_EXCLUDEFROMCAPTURE` hides the NullView window from software capture. It does not stop a camera pointed at the screen.
- **Threat monitor warnings are best effort.** Process names can be spoofed, the capture-tool list is not exhaustive, and some tools consume `PrintScreen` before polling sees it. Clipboard image detection is the fallback for that case. Copying any ordinary image also triggers the alarm and clears the clipboard.
- **DPAPI memory protection is not a KDF.** `CryptProtectMemory` ties protection to the current logon session; it is an extra layer for idle buffers, not a replacement for zeroizing keys on lock.
- **Mount Drive does not protect other windows.** An editor on `Z:\` draws its own window, and Windows capture protection for NullView does not cover it.
- **External programs may write plaintext elsewhere.** NullView keeps decrypted data in RAM, but Office, IDEs, and Git can create their own local caches, logs, swap files, or crash dumps on the physical disk.
- **Viewer memory is not perfectly erasable.** NullView wipes its own buffers, but text and texture caches inside the GUI and graphics driver cannot be guaranteed to be wiped completely.
- **Exports and drag-and-drop sources.** Exporting decrypts a file to disk. Encrypting a dropped file does not remove the original plaintext file unless you explicitly choose to do so.
