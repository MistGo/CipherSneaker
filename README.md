# CipherSneaker

CipherSneaker is a personal, portable, offline encrypted vault for Windows,
open source under the MIT License. Capture exclusion requires Windows 10 version
2004 or newer (or Windows 11); Windows rejects unlocking when it cannot confirm
that protection. Files are stored as encrypted `.vault`
containers with encrypted names and metadata, and can be viewed and edited with
the built-in tools without writing decrypted copies to disk. The core
application is a single `CipherSneaker.exe`; it needs no browser engine, WebView2
or Chromium.

> **Pre-release status.** No stable release exists yet. Formats and APIs may
> change until 1.0. No active development plan is published in this snapshot.
> See [FORMAT.md](FORMAT.md) for the current container format specification.

> [!WARNING]
> **No independent security audit yet.** CipherSneaker is built for everyday
> personal privacy and better digital hygiene, not for classified, life-critical
> or other high-risk data. Keep tested backups.
>
> Code and documentation are largely AI-written under human direction and
> review. The author remains responsible for the result.

## Features

- **Vault Explorer.** Collapsible directory tree built from encrypted virtual
  paths (folders first, directories start collapsed). Drag-and-drop files and
  folders for recursive import with empty-directory markers, import preview,
  compression toggle with saved-bytes statistics and an optional TTL. The
  import preview accepts compound durations such as `2d 3h 15m 10s` or a local
  calendar date such as `2026-12-31 23:59`, and lets every file override the
  batch default (including `never`/`0`).
  Export files or directory trees with AEAD/SHA-256 verification, edit text in
  the internal editor, open **History**, and best-effort zero-overwrite delete.
  Large deletions run in the background with byte progress and cancel only
  between whole files. Search virtual paths (`Ctrl+F`), pin favorites and
  filter by favorites.
- **Format version 2, AES choice and metadata concealment.** New containers are
  written with canonical size-class padding, an authenticated final-block
  marker, and a fixed external timestamp. The **New files** menu chooses
  XChaCha20-Poly1305 (suite 1, default), AES-256-GCM (suite 2) or
  Kuznyechik-MGM (suite 3). Existing files are read using the suite recorded
  in each authenticated header. See [FORMAT.md](FORMAT.md) for the exact wire
  format.
- **Read-only and Work sessions.** Choose Built-in explorer (default),
  Read-only drive or Work session before unlocking. Read-only mode blocks
  mutations and hides expired entries without purging them.
- **Secure Viewer.** Built-in previews cover PNG, JPEG, WebP, PDF, text/source,
  audio and video files. Audio and video are authenticated and streamed in
  64 KiB chunks to the optional `ffplay` backend through stdin, without a
  plaintext media file on disk. Install `ffmpeg` and keep `ffplay` on `PATH`
  for media playback. Audio stays headless, while video is shown in the
  separate ffplay window and therefore is outside CipherSneaker's window
  capture exclusion. The viewer can copy a decoded image as PNG to the
  protected clipboard with the same automatic clearing and Windows clipboard
  exclusions as private text copies.
  It also includes a read-only **HEX viewer** for everything else. Opening an unknown
  binary file now shows its bytes instead of refusing the preview; the **HEX**
  action in the explorer opens any file in that view. Each 4096-byte page has
  zero-padded offsets, grouped hexadecimal bytes and a printable-ASCII column;
  Previous/Next page and decimal or `0x`-hex offset jumps work for files of any
  size. Pages are loaded with authenticated range reads and no wrapping or
  selection; **Show again** restores a page sealed by a screenshot alarm.
  Text pages show IDE-style line numbers that continue across page boundaries,
  and the header shows the visible line range. Text uses authenticated 1 MiB
  pages with Auto-detect or a manual **Character encoding** selection: UTF-8
  (including ASCII), Windows-1251, CP866/IBM866, KOI8-R, KOI8-U, Windows-1252,
  UTF-16 LE and UTF-16 BE. Auto-detect handles valid UTF-8, UTF-16 BOMs and
  legacy guesses from a leading sample; the selection can be changed without
  altering the stored file and the active decoded encoding is shown. Legacy
  detection is a heuristic, not proof, and BOM-less UTF-16 may need a manual
  choice. Unknown extensions are sniffed as UTF-8 text or a UTF-16 BOM; other
  binary-looking unknown extensions open as HEX. Text and HEX areas are bounded
  vertical scroll areas with mouse wheel, Arrow Up/Down, Page Up/Down, Home and
  End; changing pages returns to the top. PDF pages render on demand. Images
  and PDFs are decrypted into memory as a whole. Text selection in the viewer
  is disabled. Text and HEX are drawn on the same fixed black code canvas with
  light monospace text as the editor, in both themes.
- **Internal Text Editor.** Creates and edits UTF-8 text files in memory by
  content, regardless of extension/MIME type. Saves encrypt atomically into
  `.vault`; the editable buffer lives directly in page-locked protected memory,
  is zeroized on close/lock, and is temporarily encrypted in place with Windows
  DPAPI while hidden by a screenshot alarm. A visible non-selectable gutter
  shows logical line numbers (wrapped visual rows do not receive extra
  numbers); the editing surface uses the same fixed black code canvas and
  light text in both themes. The editor shows line, character, byte and
  changed-line counters, plus a saved or unsaved indicator. Select a file in
  the explorer and press **Space** for a Quick Look preview.
- **Responsive entry loading.** The `.vault` directory is enumerated, then
  encrypted headers are authenticated in a background job instead of blocking
  the unlock frame. Immediately after unlock the explorer shows the **Loading
  vault files** progress panel with the current file count, total candidates,
  percentage bar and spinner; the window continues processing input and
  repainting while large vaults load. Expired-entry purging also runs in that
  worker, and unreadable or damaged `.vault` candidates are counted without
  revealing paths. Fast periodic refreshes use a short visibility delay and
  never replace an open viewer/editor; after a slow scan the automatic refresh
  interval grows from 3 seconds up to 2 minutes, avoiding repeated stalls.
- **Document history and Crash Recovery.** The newest 10 snapshots (up to
  32 MiB combined container bytes) per document, named checkpoints, encrypted
  `.csversions-*` archives and restore with confirmation. Encrypted
  `.cswrite-*` journals and `.csdraft-*` drafts let Crash Recovery classify and
  recover interrupted saves on unlock.
- **Mount Drive (WinFsp 2.x).** Native drive with lazy range reads, protected
  memory for write buffers, atomic persistence after a 300 ms debounce, vault directory
  lock, case-insensitive paths keeping stored parent casing, move transactions
  and normal/forced unmount. Requires `winfsp-x64.dll`; without it the portable
  viewer and explorer still work.
- **Notes, favorites and private clipboard.** Encrypted `.ciphersneaker-notes`
  stores Secure Notes with CommonMark-style Markdown rendering for headings,
  emphasis, strong text, strikethrough, links, lists, task lists, blockquotes,
  code blocks, inline code, rules and footnote references;
  autosaved drafts and 10 checkpoints per note, plus favorites. Text copied through
  the app is marked to opt out of
  clipboard monitoring, clipboard history and cloud clipboard upload where
  Windows supports those formats, and is cleared after 30 seconds or on lock,
  sleep, hibernation and exit while the clipboard still contains that copy.
- **Backup & Restore.** Independent `.csbackup` generations containing wrapped
  settings, an encrypted manifest and verified ciphertext payloads. Verify,
  Test Recovery into a temporary directory, and Restore into a new folder.
  In the restore dialog choose the generated `.csbackup` folder itself, not its
  parent directory.
  Test Recovery stages only the encrypted backup artifacts and wrapped settings
  under TEMP for verification; it does not decrypt files into that directory,
  and attempts to remove its staging folder on normal completion, error or
  cancellation. An abruptly terminated process can leave that encrypted partial
  directory behind; there is no startup sweep for it.
- **Vault Doctor.** Read-only Quick scan and Full verification + Duplicate
  Finder, compression/statistics, encrypted inventory baseline and a portable
  diagnostics JSON without names, paths, hashes or error text. Isolated mode can
  open the vault without replaying move journals or purging expired entries.
- **Windows protection.** `WDA_EXCLUDEFROMCAPTURE`, background threat/screenshot
  monitor, locking on sleep, hibernation, session lock and display-off events,
  idle auto-lock, Panic Lock, secure clipboard and executable SHA-256 integrity
  check. The screenshot alarm reacts to `PrintScreen`, `Win+Shift+S` initiated
  in CipherSneaker and new clipboard images in that app's context; unrelated
  background screenshots are observed but left untouched. Hover over the
  coloured guardian bar for a full report with
  running programs, capture tools, last scan and screenshot-like activity,
  plus context-specific advice.
- **Adaptive theme.** CipherSneaker follows the Windows light/dark app theme
  live by default. The **Theme** menu can instead lock it to Light or Dark; the
  choice is saved in app preferences. Panels, warnings, error/success colours
  and alert boxes are selected from the active theme instead of assuming a dark
  background. Code canvases (editor and Secure Viewer) remain deliberately
  black with light text in both themes.
- **Audit Log.** An encrypted local journal of selected actions: successful
  vault unlocks and locks, background operations, document saves, export
  starts, screenshot alarms, preference changes and explicit audit clears.
  Open **Audit log** in the toolbar to read newest-first entries or clear the
  history. It is bounded to 500 recent entries and is not a tamper-proof
  security control; its precise coverage and limits are documented below.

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
- **Per-file containers.** Each `.vault` file has a random 16-byte HKDF salt
  and separate `header_key`, `body_key` and `footer_key` derived with
  HKDF-SHA256. The authenticated cipher suite ID is appended to every HKDF
  label and bound into all AAD. **Suite 1** is XChaCha20-Poly1305 (24-byte
  nonces, default); **suite 2** is AES-256-GCM (12-byte nonces); **suite 3** is
  Kuznyechik-MGM (16-byte nonces). Only one suite is used for each container.
  All three are implemented and tested, and unknown suites are rejected before
  decryption.
- **Block format.** Plaintext is split into independent 64 KiB blocks. Each
  block is compressed with Zstandard only if that makes it smaller, then
  encrypted with the file's selected suite using its own counter nonce and AAD.
  Version 2 cryptographically marks only the last block as final. The encrypted
  JSON header stores name, size, creation/optional-expiry timestamps, MIME type,
  virtual path and directory marker. The encrypted footer stores the offset
  table, plaintext SHA-256, compression option, body end and authenticated
  padding. Full decryption verifies the SHA-256 and final-block marker; range
  reads authenticate only the footer and overlapping blocks. Full decryption
  rejects truncation, reordering, appended data and cross-file splicing.
  Non-empty range reads do not recompute the whole-file SHA-256. See
  [FORMAT.md](FORMAT.md) for the byte-level specification, size classes,
  reference-design comparison and zero-length range case.
- **Memory hygiene.** Keys and decrypted buffers are wiped with `zeroize`;
  key types and credential buffers redact their contents in `Debug`; vault
  metadata `Debug` still shows encrypted-at-rest names and paths. On Windows,
  `SecretKey` and
  `MasterKey` (including generated and per-file derived keys) try to use
  page-aligned `LockedBuffer` pages pinned with `VirtualLock`; a refused key
  lock falls back to zeroizing ordinary memory without its own UI warning. A
  growable `ProtectedBuffer`
  extends this to AEAD/header/footer/block plaintext, range reads, compressed
  block output, writer input, PDF backing and decoded/render pixel sources,
  image RGBA, mount file bodies, Secure Notes drafts and saved versions, and
  credential/editor fields. `ProtectedText` implements egui's editable text
  interface directly over that memory. The process raises its working-set
  quota for a 256 MiB protection budget (more for a larger single buffer). If
  Windows still refuses a lock for a `ProtectedBuffer`, it falls back to
  zeroizing memory and the security bar warns that active memory may be
  pageable. Keyfile/recovery/TOTP provisioning and some other authentication
  objects use zeroizing ordinary memory.

  A screenshot/clipboard-image alarm seals hidden editor text, viewer text,
  Secure Notes drafts/history and the password-change form in place with DPAPI
  `CryptProtectMemory` (`SAME_PROCESS`); the byte API is closed while sealed,
  and explicit Show again restores them. Other credential inputs remain pinned
  while open and are cleared when the form closes or the vault locks. Lock,
  close, expiry and failure paths drop and zeroize the authority buffers.
  This is not perfection: egui's frame, undo and accessibility copies, fonts
  and glyph caches, image/hayro decoder and renderer internals, GPU/DWM/driver
  memory, and some authentication objects remain ordinary memory. No normal
  Windows process can forbid its own pagefile/hibernation/dump image; see
  **Limits and honest notes**.

### Vault settings, recovery and throttling

`.vault-config.json` holds only wrapped keys and public parameters: Argon2id
salt and cost, key-file flag, password/recovery wraps, TOTP flag and (when
enabled) the sealed TOTP secret. It never stores the password, key file, master
key, recovery code or failed-attempt state.

- **Recovery code** is always generated at setup. Initial setup has a
  **Save recovery code** screen that shows the code once with Copy and Save as
  TXT actions, and an explicit **I saved it — continue to verification**
  button. After that button the code is hidden and cannot be reopened: the
  verification-only screen contains the recovery-code input and confirmation
  controls, but no code text, reveal button, copy button or save button. Only
  a matching normalized code enables vault creation (case, spaces and hyphens
  are ignored by the parser). Going back to the password step discards that
  code and generates a new one next time.
  The replacement code during recovery reset retains its separate timed-reveal
  flow. Wrong confirmation input is a local retry, not an unlock attempt. A
  plaintext TXT remains the weakest storage option and keeps its warning.
- **TOTP toggle.** Disabling requires a current code and removes the sealed
  secret. Enabling generates a new secret, shows a QR code and requires
  confirming the first code.
- **Recovery reset.** A valid recovery code unwraps the master key and allows a
  new password, optional new TOTP enrollment and a new recovery code. Existing
  `.vault` files stay readable because the master key is unchanged.
- **Password change** creates a new password-side Argon2id salt and password
  wrap (and can change the key-file setting); TOTP and the recovery code remain
  valid.
- **Failed-attempt throttling.** Wrong passwords, TOTP codes and recovery codes
  share one counter in `.vault-state.json`. The first 4 failures are free;
  delays then grow 30 s, 1 min, 2 min, 5 min, 15 min, 30 min, 1 h. Blocked
  attempts are rejected before Argon2id runs; successful unlock/recovery resets
  the counter; moving the clock backwards cannot shorten the delay. There is no
  automatic vault wipe.

### Windows protection

- `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides the CipherSneaker
  main visible top-level window (all private screens are rendered into it) from
  software screenshots and screen recording. CipherSneaker re-reads the live
  affinity instead of trusting the startup call. If Windows reports that the
  exclusion is gone, it hides the private UI, locks and wipes the vault, then
  reapplies the affinity; unlocking is refused until a fresh read confirms it.
- The global privacy-curtain hotkey **Ctrl+Alt+Shift+L** is registered on the
  dedicated notification window. Pressing it locks the vault through the
  normal lock path and hides private UI. That path attempts to flush an active
  drive; if the final flush still fails, it discards remaining dirty buffers,
  reports how many files were affected, and stays locked with a warning.
  Registration failure is visible in the security bar.
- A second check samples active display paths about once per second and shows
  the monitor count and topology (internal/external, clone or extend) in the
  security bar. `WM_DISPLAYCHANGE`, a changed count/mode, or a failed query
  locks the vault before capture exclusion is trusted again. Tests cover
  the notification messages, topology classification, changed-snapshot lock,
  and a real hidden window whose affinity is cleared and restored.
- Windows power and session notifications lock the vault on the
  suspend/hibernate notification, on session lock, logoff or disconnect, and
  when the console display is switched off or dimmed. A dedicated hidden
  notification window receives them in its own window procedure: registered
  power-setting notifications can be sent directly rather than queued, so they
  do not pass through winit's message-loop hook. It also handles
  `WM_QUERYENDSESSION` and `WM_ENDSESSION`, and wakes the UI immediately rather
  than waiting for the periodic repaint. With the built-in
  explorer, the lock drops the master key, private UI state and any
  still-matching private clipboard contents. An active WinFsp mount first stops
  new I/O and hides private UI, then synchronously attempts to flush pending
  writes before consuming the mount. The driver, plaintext buffers, master key
  and directory lock are released before the lock handler returns. If the
  flush fails, the vault still locks and reports the error and number of
  changed files whose pending writes were discarded; already flushed data
  remains intact. The warning stays on the lock screen across later resume
  notifications until the next successful unlock. After resume the vault stays
  locked. If these notifications cannot be registered, the security bar shows
  a warning.
- Private clipboard copies carry the Windows opt-out formats
  `ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard`, each with a
  zero DWORD. Windows 10+ uses them to keep the secret out of its monitoring,
  history and cloud clipboard; consumers that ignore those formats remain a
  risk. The access bar states this limit. A copy is cleared with all clipboard
  formats after 30 seconds, on lock (including sleep/hibernation and display
  off), and during normal exit with bounded retries if another process has the
  clipboard open. Clearing is skipped when another application replaced the
  content first, so unrelated clipboard data is not destroyed.
- At startup CipherSneaker checks whether Windows has a hibernation image file
  and, if so, keeps a warning in the security bar naming `hiberfil.sys` and the
  pagefile. CipherSneaker locks on the hibernation notification, but it cannot
  erase memory Windows writes to those files. Disabling hibernation and fully
  powering off reduce that exposure but do not erase images already written.
  The warning is informational and does not claim to prevent the write.
- The background monitor checks `PrintScreen`, the `Win+Shift+S` chord and
  clipboard image formats (`CF_BITMAP`, `CF_DIB`, `CF_DIBV5`, `PNG`) every
  **100 ms**, and scans
  processes every **1.5 s** (dangerous capture tools; medium built-in Windows
  components only with a visible non-cloaked window). Events wake the UI
  immediately instead of waiting for the next repaint. Each scan also records
  the sorted unique process names for the guardian hover report; that list is
  local session state and is never written to the audit log or other disk file.
- **Context matters.** `PrintScreen`, or a new clipboard image when the
  clipboard sequence changes, raises the alarm and clears that clipboard image
  only while a CipherSneaker window is foreground. `Win+Shift+S` is reserved by
  Windows and cannot be registered as a normal hotkey, so the monitor polls its
  Windows/Shift/S components; when the chord is observed while CipherSneaker
  is foreground (or just became covered by the snipping overlay), it raises the
  alarm immediately and remembers for 60 seconds that the resulting new
  clipboard image belongs to that capture flow. Other hotkeys and new clipboard
  images from another foreground app are recorded as ignored observations
  without clearing the clipboard or hiding anything. A clipboard image that
  already existed before focus returns is not treated as a new capture.
  Capture exclusion still protects CipherSneaker's own window pixels when it
  is behind another window.
- On a foreground alarm the monitor tries to clear the triggering clipboard
  image if unchanged and hides Secure Viewer, internal editor text, Secure
  Notes, setup/TOTP secrets and recovery previews. Viewer text, HEX pages,
  editor text, Secure Notes drafts/history and the password-change form are also
  DPAPI-sealed in memory until **Show again** restores them. Other credential
  inputs remain pinned but are not DPAPI-sealed on this alarm. The
  crash-recovery preview is discarded and must be requested again.
- The coloured top bar is a guardian status with hover details. Its report
  shows capture-exclusion state, monitor health, active alarm, the latest
  screenshot-like observation and whether it was acted on or ignored as
  background activity, capture-capable programs, all unique running process
  names from the latest inventory, the scan time, clipboard state and
  protection warnings. It gives short advice based on those conditions (for
  example lock now, restart after a monitor failure, avoid hibernation, or
  update memory/display settings), and explicitly states that camera/hardware
  capture and a compromised account are outside its boundary. The process
  names and advice are visible only while the app window is displayed.
- Independent of the event-driven locks above, auto-lock triggers after 5
  minutes idle or on window minimize. Normal window close stops a running job,
  saves notes, clears private state and clipboard through the shutdown path,
  then exits; it is not the idle auto-lock event. Panic Lock discards
  pending writes. External editors on a mounted drive are outside capture
  protection.
- The **Auto-close** menu in the access bar selects a full exit after 1, 5, 15,
  30 or 60 minutes without keyboard or mouse input, or turns it off. The
  default is 30 minutes and applies only after this process has unlocked a
  vault. Auto-close first cancels active background work; if cleanup cannot be
  confirmed it locks and stays open with a warning. It then tries to flush and
  unmount an active Work Session drive. If that mount flush still fails, the
  same lock path discards the remaining pending writes, reports how many files
  were lost and stays open and locked; it does not exit with temporary
  plaintext. A clean exit wipes UI state, plaintext buffers and keys. Normal
  shutdown retries a still-pending private-clipboard clear. The choice is stored without
  secrets in `.ciphersneaker-preferences.json`; invalid or oversized contents
  fall back to the 30-minute default and show a warning.

### Audit log

The local **Audit log** (`.ciphersneaker-audit-log`) is a bounded, encrypted
journal for the user: it helps reconstruct what happened in a session, review
when the vault was unlocked or locked, see what actions were started or
completed, and check whether the foreground screenshot alarm was raised.
It is not an authorization mechanism and does not attribute actions to a
specific person: anyone who can use the unlocked vault can perform the same
actions. Failed unlock attempts are not written to it because the encrypted log
cannot be opened without the master key; existing failed-attempt throttling
state remains separate.

- Entries are selected at explicit call sites: successful unlock/lock,
  background-operation start, completion/failure/cancel messages, deletion
  scheduling and results, document saves, export starts, screenshot alarms
  and preference changes. Preview rendering, keystrokes, file contents,
  clipboard content, passwords, recovery codes, key material and ignored
  background screenshots are not logged.
- The archive is encrypted and authenticated with a subkey derived from the
  vault master key. It uses the current vault container format, so its size is
  padded and its external timestamp normalised. The number of entries is
  capped at 500; older entries are discarded. Plaintext entries exist in
  memory only while the vault is unlocked and are wiped on lock/close.
- **Audit log** opens a newest-first viewer. You can clear previous entries
  after confirmation (one "cleared" marker remains), or explicitly reset a
  damaged/unreadable log. A corrupt log is never overwritten automatically.
- It is deliberately **not a tamper-evident or external audit trail**. Any
  process that can obtain the unlocked key can read, rewrite or delete it, and
  the log file is not included in backups. For reliable external investigation
  use an append-only destination outside the vault and Windows account.

### Integrity and recovery

- New containers and file exports use a temporary file; tree exports stage a
  temporary directory. Their contents are flushed with `sync_all` and renamed.
  Export cleanup is best effort and reports a path if plaintext cannot be
  removed.
- Export requires an explicit plaintext warning and confirmation before the
  destination picker. Explicit file/tree staging uses
  `.ciphersneaker-export-*.tmp` next to the chosen destination. The application
  first creates it empty, captures its NTFS volume serial/file index, and
  durably records the path and identity in a versioned per-process journal
  under `%LOCALAPPDATA%\CipherSneaker\pending-cleanup\` before any plaintext is
  written. The journal also records the owner's PID and process creation time.
  It is encrypted with user-scope DPAPI (`CryptProtectData`), written to a
  unique sibling, flushed, synced and atomically renamed, then the directory
  entry is flushed. Success, cancellation and clean failure untrack staging.
  Every launch scans the global per-user journal directory regardless of the
  vault or working directory. Dead-owner cleanup deletes only owned absolute
  names and refuses reparse points. Versioned journals also record and verify
  NTFS identity, so a replacement at the old path is not deleted; legacy
  `.json` entries have no identity and are limited to owned absolute names.
  Cleanup preserves the final exported copy. Plaintext
  compatibility parsing is limited to old `.json` journals; a `.dat` is never
  accepted as plaintext. Issues remain visible in the security bar. Normal
  window close stops/joins a running job and cancels the close with a warning
  if cleanup cannot be confirmed; worker-panic cleanup is also reported.
- Document saves journal the intended write (`.cswrite-*`), checkpoint the
  previous content, sync the draft ciphertext, verify hashes, then rename into
  place. Crash Recovery classifies leftover journals as Completed, Interrupted,
  Recoverable, Expired or Conflict and never replays over a changed file.
- Tree moves use an encrypted `.ciphersneaker-move` journal with separate key
  derivation and SHA-256 digests; recovery either finishes cleanup or rolls back
  partial copies. Conflicts block normal access; Vault Doctor shows the plan.
- Backups include wrapped settings (stored as `settings.json` and restored as
  `.vault-config.json`), notes, inventories and history archives; manifests,
  settings hash and every payload are verified. Restore never merges into an
  existing folder.
- The executable verifies its appended 40-byte SHA-256 trailer (`CSH25601`); a
  hash mismatch blocks the UI. A missing/invalid trailer magic is reported as
  `Unsealed` and allowed with a warning. This is tamper evidence, not a digital
  signature.

## Vault directory files

| Path | Purpose |
|---|---|
| `*.vault` | Encrypted containers (flat directory; names/paths are inside the header) |
| `.vault-config.json` | Wrapped keys and public vault settings |
| `.vault-state.json` | Failed-attempt counter and last failure time |
| `.csversions-*` | Encrypted per-document version archive (names, dates, prior ciphertext) |
| `.cswrite-*`, `.csdraft-*` | Document save journal and verified draft ciphertext |
| `.ciphersneaker-move` | Encrypted move transaction journal |
| `.ciphersneaker-notes` | Encrypted Secure Notes and favorites |
| `.ciphersneaker-inventory` | Encrypted Vault Doctor baseline |
| `.ciphersneaker-audit-log` | Encrypted local activity history (up to 500 selected actions; not included in backups) |
| `.ciphersneaker-preferences.json` | Non-secret app preferences: auto-close delay and selected cipher for new files |
| `%LOCALAPPDATA%\CipherSneaker\pending-cleanup\` | Per-user DPAPI-encrypted export cleanup journals (outside the vault; legacy vault-local journals are also scanned) |
| `.ciphersneaker-mount.lock` | Active session lock |
| `*.csbackup/` | Backup generations (usually stored on another disk) |
| `.ciphersneaker-*.tmp` | Transient atomic-write files or staged-export directories; normally removed by their operation |

## Project layout

```text
src/
├── crypto.rs          # Argon2id, HKDF-SHA256, XChaCha20-Poly1305, AES-256-GCM, Kuznyechik-MGM, key types
├── protected.rs       # growable VirtualLock-backed plaintext buffers and DPAPI sealing
├── vault_format/      # block container: mod, header, block, footer, reader,
│                      # writer, verification, range_cache, concealment
├── auth/              # auth mod, config, password, totp, throttle
├── storage/           # mod (Progress/Space), transactions, backup, health, verified
├── versions.rs        # document history and crash-recovery journal
├── app/               # mod, session, import, export, editor, recovery, backup,
│                      # audit, daily, doctor_ui, jobs, preferences, protected_text
├── mount/             # mod (VFS), winfsp.rs (adapter), tests.rs
├── win_security.rs    # capture exclusion, power/session/logoff notifications,
│                      # DPAPI/VirtualLock helpers, process mitigations, idle detection
├── integrity.rs       # startup SHA-256 self-check via appended trailer
├── ui.rs              # egui interface and Secure Viewer
├── main.rs            # eframe entry point
└── lib.rs             # library root
scripts/
├── seal_exe.py        # appends integrity trailer after a release build
└── release_sign.py    # Ed25519 keygen/sign/verify via OpenSSH ssh-keygen
tests/                 # integration tests, hidden-window notifications and current format vectors
```

## Build, test and release

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo audit
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --locked
cargo build --release --locked
python scripts\seal_exe.py target\release\CipherSneaker.exe
```

At the latest local verification on 2026-12-28, formatting, clippy, all-targets
checking, the full test suite and rustdoc passed. `cargo audit` did not pass: the
locked transitive `zbus 5.19.0` dependency is reported under
`RUSTSEC-2026-0724`, and `zbus_names`, `zvariant` and `zvariant_derive` are
reported as unmaintained. The dependency graph must be updated or the advisory
must be reviewed before this can be described as a clean audit.

If a Windows workspace or sandbox gives the `target` directory a Low integrity
label, child test processes can fail with `PermissionDenied` while creating
temporary files or locked buffers. Normalize the build artifacts before testing
with `icacls target /setintegritylevel "(OI)(CI)Medium" /T /C`.

The release build produces `target\release\CipherSneaker.exe`; run
`seal_exe.py` after every release build. Windows ignores the appended PE
trailer, and the sealed executable stays runnable. When WinFsp 2.x is installed,
`cargo test` also runs a real-drive roundtrip test (file I/O, Unicode names,
pagination, rename/delete, Git workflow, remount persistence, normal and forced
unmount); otherwise that test is skipped. The integration suite also includes
`tests/power_notifications.rs`, which uses a hidden window and the real Windows
message queue to check the posted-notification hook. The independent
`tests/vectors_v2.rs` covers independent complete-container vectors for suites
1 and 2. RFC 9058 primitive vectors cover Kuznyechik-MGM, while
`tests/stage_c_format.rs` and `tests/vault_format.rs` cover all three suites,
final-block flags, size classes and external timestamps.
Real WinFsp tests return early and count as passed when the driver is absent.
The mounted roundtrip includes a Git workflow step only when `git` is on
`PATH`; separate tests cover the native read-only drive and forced unmount.

The `.cargo/config.toml` configuration statically links the MSVC C runtime into
x86_64 release and test executables. The sealed application therefore runs as a
single portable executable without the Visual C++ redistributable or WebView2;
WinFsp remains optional and is loaded dynamically only when Mount Drive is used.

### GitHub Actions artifact

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on pushes to `main`,
pull requests and manual `workflow_dispatch`. It installs `cargo-audit` and
audits the locked dependency graph first, then runs formatting, clippy, tests,
rustdoc checks and a locked release build. Finally it seals
`target/release/CipherSneaker.exe`, writes `SHA256SUMS.txt` for that sealed file
and uploads both with `actions/upload-artifact@v6` as
`CipherSneaker-windows-x64-<run_number>` for 14 days. Download it from the
workflow run's **Artifacts** section. This is an unsigned CI build artifact,
not a GitHub Release or a signed release; each run has its own retention and
artifact names are unique per run.
The audit step is currently expected to report the transitive `zbus` advisory
listed above until the dependency graph is refreshed.

Release signing helpers use OpenSSH `ssh-keygen` through `scripts/release_sign.py`
(`keygen`, `sign`, `verify`). Keep the private key outside the repository and
publish only the `.pub` file and detached `.sig`. No public release-signing
key, detached signature or checksum set is present in the repository.

## Limits and honest notes

- **Secure deletion is best effort.** Zero-overwrite before unlink cannot
  guarantee erasure on SSDs, NTFS journals, Volume Shadow Copies, backups or
  cloud sync. Deletion runs on a background worker with byte progress and
  cancellation only between whole files; a single large container can still
  take time to finish before the job or cancellation completes. Live `.vault`
  containers are overwritten; history sidecars are only unlinked. Lock, close
  and auto-close wait for the worker to stop. A per-file failure is reported
  after any earlier files were already deleted, and a failed partial overwrite
  can leave that container unusable.
- **Filesystem metadata concealment is partial.** Encrypted containers are
  padded to size classes (powers of two from 4 KiB through 1 MiB, then 256 KiB
  steps) with an authenticated footer padding of at most about 512 KiB, and
  protected files written by the vault are stamped with one fixed external
  timestamp. Names, paths, original size and content remain encrypted. Padding
  reveals the class rather than the exact length, which is still coarse-sized
  information for large files; file count, existence, addition/removal timing,
  directory timestamps, total disk use, filesystem allocation, journals,
  shadow copies, backups and exports are not hidden. Public settings,
  preferences, keyfiles and recovery text are not normalised. The timestamp
  policy is tested on NTFS. This is not plausible deniability or a promise to
  hide that the vault exists.
- **Text-encoding detection is best effort.** The read-only viewer can decode
  the listed legacy tables, with UTF-8 and BOM-labelled UTF-16 detected first
  and Windows-1251/CP866/KOI8 guesses made by a statistical detector from a
  leading sample. Short, mixed or unusual text can be guessed incorrectly;
  choose the encoding manually when that happens. BOM-less UTF-16 and encodings
  outside the menu are not auto-detected. Legacy auto-detection applies only
  when the authenticated metadata already identifies text; an unknown-extension
  legacy-encoded file opens as HEX instead. The internal editor remains
  UTF-8-only. Viewing never rewrites the original encrypted content.
- **HEX is a byte view, not a format parser.** It shows raw decrypted bytes for
  any file, including binary and encrypted-archive data; it does not decode
  media, decompress archives or recover damaged containers. Only the displayed
  4096-byte page exists in the protected viewer text at a time, making it
  suitable for large files. The screen is read-only and non-selectable.
- **Screen protection is not absolute.** It does not stop a camera pointed at
  the screen. Threat-monitor warnings are best effort: process names can be
  spoofed, tool lists are incomplete, some tools consume `PrintScreen` before
  polling sees it, and a background program copying an image while
  CipherSneaker is foreground can still look like a new screenshot. The
  foreground rule intentionally trades some alarm coverage for not deleting
  unrelated screenshots: a screenshot tool that takes foreground before the
  clipboard event is observed is ignored unless the observed `Win+Shift+S`
  chord carried CipherSneaker's foreground context; capture of its pixels
  remains blocked by `WDA_EXCLUDEFROMCAPTURE`. Key polling, shortcut hooks and
  clipboard formats vary by Windows build, so detection is best effort. The
  guardian reports only what it observed; it cannot know about every screenshot
  taken outside the app.
- **Self-hash is tamper evidence, not a signature.** Anyone who patches the
  executable can recompute the trailer; authenticity relies on the detached
  Ed25519 release signature.
- **TOTP and throttling are local best-effort guards.** With `.vault-config.json`
  password guesses can be tested offline without TOTP, and deleting or editing
  `.vault-state.json` resets throttling. Setting the clock forward bypasses a
  delay.
- **Memory is not perfectly erasable.** Application-owned plaintext authority
  buffers try locked pages when Windows accepts them, and hidden viewer/editor
  text, notes and password-change fields are also DPAPI-sealed. A refused
  `ProtectedBuffer` lock is surfaced as a warning; keys fall back silently.
  Egui keeps ordinary frame/undo/accessibility copies and font glyph atlases,
  image/PDF crates use their own unpinned decoder/render scratch, and GPU
  textures and driver/DWM caches cannot be guaranteed to be wiped. Keyfile,
  recovery/TOTP provisioning and some other authentication objects use
  zeroizing ordinary memory. Locking pages does not exclude a memory image, a
  same-user process with sufficient access can inspect an unlocked process, and
  Windows may write active memory to pagefile, `hiberfil.sys`, or a system dump.
  CipherSneaker does not claim to erase those OS images.
- **Clipboard protection has limits.** While a copy exists, other software
  running under the same account can read or retain it. Clearing is best effort
  if another process keeps the clipboard open; a crash or forced termination
  bypasses the timer and shutdown clear. The history and cloud opt-out formats
  work only where Windows and the consuming application honor them.
- **Capture testing is not absolute.** `WDA_EXCLUDEFROMCAPTURE` and the
  affinity/display checks were verified through the Windows API and real
  display events. A real OBS window-capture source showed only a black window
  with the captured cursor, a physical privacy-hotkey press was verified, and
  the user's separate Discord screen-share test did not capture CipherSneaker.
  The user declined Zoom installation; it was not tested and is recorded as a
  waived third-party check. Camera, external hardware capture and external
  editors on a mounted drive are outside the program's control.
- **Crash cleanup is best effort.** The journal ordering and per-user discovery
  cover an ordinary forced process termination even when the next launch uses
  another directory. A lost/corrupt journal, changed path or object identity, a
  locked destination, storage failure after reporting a successful flush, or a
  different user profile can still leave plaintext behind; reported failures
  must be resolved manually. Power-loss cache behavior and backups/VSS/cloud
  copies are outside what the application can verify or erase.
- **Some operational metadata is plaintext.** Public KDF parameters, wrapped-key
  envelopes, throttling state and the auto-close choice are not encrypted. The
  cleanup journal is DPAPI-user-encrypted under
  `%LOCALAPPDATA%\CipherSneaker\pending-cleanup\` and contains destination
  directory names, random staging names, PIDs/timestamps and NTFS identities,
  but no exported content or vault plaintext; it exists only during an export
  or after an interrupted one. DPAPI decryption needs the same Windows user
  profile, so a reset profile may be unable to clear an old staging file and the
  journal will remain with a warning. A stolen
  disk can still reveal the plaintext public settings listed above. The
  encrypted artifacts are not designed to yield contents, history or backups
  without credentials, but offline password guessing and future cryptanalytic
  findings remain possible; no independent audit has validated this claim.
- **Suspend, hibernation and pagefile are not fully controlled by the app.**
  Locking starts when Windows delivers the notification, but Windows may
  persist RAM in `hiberfil.sys` or the pagefile before that. CipherSneaker
  cannot erase those OS files; disable hibernation or power off for a stronger
  boundary. Notification registration failures are shown in the security bar.
  `WM_QUERYENDSESSION` and logoff notifications wake the UI directly and enter
  the same lock path. This is best effort: a hung UI, a blocking native dialog,
  an abruptly killed process or OS failure before the tick can still bypass the
  orderly wipe. No raw-disk, registry/MRU or pagefile/hiberfil erasure is
  claimed; those copies can reveal plaintext or metadata to an offline examiner.
- **TTL is best effort.** Expired files are rejected by decrypt/export and
  deleted during unlock/refresh/access; nothing runs while the app is closed,
  old backups retain ciphertext, and moving the clock backwards bypasses expiry.
  TTL accepts compound whole-number durations (`w`, `d`, `h`, `m`, `s`, e.g.
  `2d 3h 15m 10s`) or a local-calendar date/time (`YYYY-MM-DD HH:MM`,
  `DD.MM.YYYY HH:MM`; date-only expires at local end of day). Durations are
  counted from the import time. Per-file fields override the batch default;
  blank inherits it and `0`/`never` disables expiry for that file. Directory
  marker TTL follows the batch default. TTL inputs are not persisted as part of
  app preferences between launches. Calendar-to-UTC conversion uses the
  system's local time zone; an invalid or nonexistent local time is rejected.
- **Audit log is a self-review aid, not tamper-proof evidence.** It covers only
  the explicitly instrumented actions while the vault is unlocked; it omits
  failed unlocks, previews, keystrokes, file/clipboard contents and ignored
  background captures. The encrypted archive is bounded to 500 entries, old
  entries are dropped, and backups do not include it. Anyone who can use the
  unlocked vault or obtain its key can change or erase the history. For
  reliable external accountability, export or mirror events to a separate
  append-only system.
- **Import/export.** Import rejects overlapping vault/source trees, reparse
  points and multiply-linked files, reporting invalid sources as errors. After
  encryption succeeds the app offers optional
  original deletion; only if confirmed does it re-decrypt and compare the
  source through the same exclusive source handle before overwriting. An I/O
  error after overwriting starts can leave a partially overwritten original.
  Export decrypts files to disk; cleanup is best effort, so temporary plaintext
  can remain if cleanup fails, including after a crash. The program reports the
  path when it knows cleanup failed.
- **Mount Drive requires WinFsp 2.x.** It is an MVP filesystem: no reparse
  points, named streams, extended attributes or real byte-range locking; it
  returns a default per-mount security descriptor, not per-file Windows ACLs.
  Writes and tree moves buffer affected plaintext/ciphertext in RAM. Other
  same-user processes can read the mounted drive by design. Locking during an
  active mount stops I/O and tries a synchronous final flush before dropping
  the drive, plaintext buffers, key and directory lock. If that flush fails,
  the app stays locked and reports how many pending files were discarded; data
  already flushed remains, but unflushed changes are lost as they would be on
  an abrupt disconnect. Closing the app with an active mount cancels the close
  and keeps the pending changes available for retry when that final flush
  fails.
- **Not yet hardened for release.** No external security audit, Authenticode
  signature or automatic updater. Process mitigation policies exist as helpers
  Process mitigation policies are applied during app initialization, and startup
  fails if a required policy cannot be enabled. This does not protect against
  an administrator, a kernel component or a process that already has equivalent
  access to the user session.

## License

Licensed under the MIT License (`LICENSE`, SPDX: `MIT`).
