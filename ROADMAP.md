# CipherSneaker — unified development plan

This is the project's active plan and the single source of truth for what we do
before 1.0 and in what order. [IDEAS.md](IDEAS.md) is an archive of deferred
ideas; [RESEARCH.md](RESEARCH.md) contains research notes. Neither is a release
commitment.

**Status (2026-12-24):** Stages A and B are complete for the practical baseline
described below. Stages C and D are open. There is no tagged stable release and
the format is not frozen yet.

## 1. What we are building

**CipherSneaker is a personal offline vault for Windows with open source code.**
It can hold photographs, diaries, notes, password files, wallet backups, work
materials and other personal files. It is an encrypted filesystem inside the
regular filesystem: a reliable place to put files and a place from which they
are easy to retrieve.

The goal of 1.0 is not to beat other programs by feature count, but to be no
worse in basic scenarios and to occupy a clear niche: a small local vault for
Windows that works without installation, administrator rights, an account or a
network connection. Capture exclusion requires Windows 10 version 2004 or newer
(or Windows 11), because older builds reject `WDA_EXCLUDEFROMCAPTURE`.

### What we promise

- **Vault contents are encrypted at rest.** File contents, names and metadata
  are not readable without the password; backups, history and journals use the
  same authenticated encryption or sealing.
- **Practical everyday exposure is reduced.** Capture exclusion, a privacy
  curtain, clipboard clearing, event-driven locking and cleanup of
  application-owned temporary plaintext are implemented with the limitations
  stated in [README.md](README.md).
- **Data safety comes first.** Writes are staged, history is available,
  backups can be verified and recovery is exercised.
- **The program can be understood without technical knowledge.** Sensible
  defaults and honest descriptions of boundaries are part of the work.

### What we do not promise

- Protection from an administrator, a malicious driver, malware or a same-user
  process with sufficient rights while the vault is unlocked.
- Protection from physical coercion, lawful seizure or a demand to reveal the
  password.
- Protection from a camera, external hardware capture, GPU/driver caches or
  external programs on a mounted drive.
- Guaranteed erasure from SSDs, filesystem journals, snapshots, backups, cloud
  versions or earlier pagefile/hibernation/dump images.
- Certification against government or industry standards.

## 2. Principles

1. **Data safety matters more than new capabilities.** A defect that loses files
   outranks any feature in the plan.
2. **Secure by default.** Core protections are enabled without configuration. If
   a protection is unavailable, the interface says so.
3. **Simplicity for the user.** Technical complexity stays inside; outside there
   are clear actions, defaults and warnings without fog.
4. **Offline is part of the product.** The primary scenario needs no network,
   account, cloud or telemetry.
5. **Proven standard tools only.** Cryptography is Argon2id, HKDF-SHA256 and
   XChaCha20-Poly1305. No homemade algorithms or certification claims.
6. **Honest boundaries.** If Windows can preserve an image of memory or another
   process can inspect an unlocked session, the documentation says so.
7. **Zero Trust is an engineering rule, not marketing.** Validate files, names,
   paths, metadata and system replies; use least privilege and fail closed.
8. **Elevated concealment is a separate mode.** It is outside ordinary 1.0.

## 3. Real-world scenarios

- **Accidental exposure:** streaming, screenshots, someone looking at the
  screen, taskbar/Alt+Tab previews, clipboard, showing one file while keeping
  the rest hidden. Needs capture exclusion, a privacy curtain, clipboard
  cleanup and display-change checks.
- **Losing control of the computer:** an unattended unlocked vault, sleep,
  hibernation, display-off, a stolen unlocked laptop. Needs event-driven
  locking, auto-lock/auto-close and a clear warning about OS memory images.
- **Theft or loss of a copy:** a stolen computer, disk, USB drive or backup.
  Needs encryption of every persisted artifact and separation of the recovery
  material from the vault.
- **Accidental distribution:** export to Desktop or a messenger, external
  editors on a mounted drive, leftover staging after a crash. Needs explicit
  export confirmation and cleanup of application-owned staging.
- **Loss of access or corruption:** forgotten password, lost keyfile/recovery
  code, power or disk failure, unverified backup, incompatible update. Needs
  staged writes, journals, history, verified restore and compatibility checks.
- **Malware and other processes:** screen capture, keylogger, memory reader,
  administrator or driver. The app minimizes secret lifetime but an infected
  or fully controlled computer is outside the boundary.
- **Elevated risk:** coercion, inspection or seizure. Decoy/panic passwords and
  plausible deniability are deliberately deferred after 1.0.

## 4. Current state

The core is implemented: `.vault` containers, password + optional keyfile,
recovery code, TOTP, attempt throttling, explorer, Secure Viewer, editor, notes,
favorites, private clipboard, document history, Crash Recovery, backups, Vault
Doctor, integrity trailer and optional native WinFsp mounting.

**Stage A is complete.** It was verified with a manual primary-scenario run on
the host and automated tests in a freshly provisioned Windows 11 Enterprise
Windows Sandbox (10.0.26100) with networking disabled. The static-CRT executable
started alone in a clean folder without the VC++ redistributable, WebView2 or
network sockets. With official WinFsp 2.2.26323 installed in the sandbox, the
native drive, read-only, roundtrip, persistence and unmount tests passed. The
sandbox run at Stage A closure had 116 tests; the final Stage B suite is larger.

**Stage B is complete as a practical baseline.** It adds event-driven lock/wipe,
hibernation warning, auto-close, clipboard opt-outs and clearing, capture
protection and privacy curtain, durable export-staging cleanup, expanded
protected memory with hidden-text DPAPI sealing, and logoff handling. Exact
implemented behavior and practical evidence are under each checkbox below.
Residual risks are not hidden: in particular, standard egui/decoder/GPU copies,
system memory images, explicit exports and offline physical media remain
outside absolute guarantees.

**Stage C is open.** There is no standalone public threat model yet, and
ordinary-user documentation, plain-language status and confirmations are not
complete. Recovery-copy confirmation UX is implemented and manually exercised,
but the broader stage is not done.

**Stage D is open.** CI runs formatting, clippy, tests, rustdoc, a sealed
Windows release build and uploads that build as a GitHub Actions artifact for
14 days; it is not a signed release. Dependency auditing, reproducible signed
builds, a Windows 10/11 manual matrix, upgrade proofs, an independent review and
format freeze remain open.

### Final verified build

On 2026-12-24 the final working tree passed:

- `cargo fmt --all -- --check`;
- `cargo clippy --all-targets --locked -- -D warnings`;
- `cargo test --locked`: **145 passed** (106 library, 9 auth, 8 crypto,
  1 power-notification integration, 20 vault-format integration and 1 vector;
  no failures or ignored tests);
- `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked`.

The sealed release at `target/release/CipherSneaker.exe` was also copied to the
user's `Documents\CipherSneaker.exe`. Final artifact:

- length **13 431 848 bytes** (13 431 808 protected bytes + 40-byte trailer);
- SHA-256 **`61bf4b049b6ec3f8635915d31dd24dcc30aa08bc69fac7524da079e80fdffc25`**;
- protected-prefix SHA-256 `885d92cbbf28f85c6ae0ab3555c3d72bafa64ade4abb49a7926ed52acd5156e7`.

A matching `SHA256SUMS.txt` is produced beside the executable by CI and locally.
Manual kill/logoff evidence below used earlier sealed Stage B builds; the final
artifact passed the complete automated checks and was rebuilt after the last
production change.

## 5. Stages before 1.0

The stages set priority order; they do not forbid parallel work. New features do
not outrank data safety or honest verification.

### Stage A. Reliable core and data preservation

- [x] **Primary scenarios:** manual host run covered creation, unlock, new text,
  viewing, search, editing, history restore, backup/verify/Test Recovery/restore
  in a fresh instance, deletion, export, write-failure retry and mount. The
  clean Windows 11 sandbox run covered the automated scenarios and app startup;
  drag-and-drop was automated rather than a manual sandbox gesture. Windows 10
  manual coverage is still a Stage D item.
- [x] **Restore on a new computer:** backup restore with recovery code and
  crash-recovery restart boundaries passed in a freshly provisioned Windows
  Sandbox. A manually created nested document, history restore and restored
  vault were also opened in a fresh process on the host.
- [x] **Native WinFsp reliability:** official WinFsp 2.2.26323 was installed in
  the clean sandbox; native roundtrip, read-only, persistence, normal and forced
  unmount tests passed. A rebuilt High-integrity executable mounted at `Z:`.
- [x] **Portable executable:** `.cargo/config.toml` links the MSVC CRT
  statically. The sealed executable imports only system libraries, opens no
  sockets, starts alone in an empty folder and also ran under a fresh standard
  local profile. WinFsp is optional and loaded dynamically.
- [x] **Local test environment:** WinFsp failures caused by inherited Low
  integrity labels are resolved by marking build artifacts Medium with
  `icacls target /setintegritylevel "(OI)(CI)Medium" /T /C`. They were not
  application defects.

**Done when:** there are no known data-loss scenarios, primary operations work
on a clean system, and a backup can actually be restored. — Met.

### Stage B. Practical protection — Baseline Security

- [x] **Event-driven locking and wiping:** the registered-notification watcher
  lives in a dedicated hidden window and receives synchronous power/session
  messages that winit's message hook missed. It maps suspend, resume, session
  lock/logoff/disconnect, display-off/dimming, display-change, privacy hotkey
  and `WM_QUERYENDSESSION`/`WM_ENDSESSION` to the UI lock path. The built-in
  explorer drops the key and private state; an active mount stops new I/O, hides
  private UI, synchronously attempts to flush, then always releases the mount,
  buffers, master key and directory lock. A failed flush stays locked and
  reports lost pending files. Tests cover success/failure and synchronous
  messages. Real host tests locked on display-off, S3 sleep and S4 hibernate,
  removed WinFsp `Z:` on resume, and preserved data after remount.
- [x] **Hibernation warning:** startup reads Windows power capabilities and, if
  a hibernation image file is present, displays a persistent security-bar
  warning naming `hiberfil.sys` and the pagefile. It explicitly says those OS
  images cannot be erased by CipherSneaker. A Windows test covers capability
  reading and the warning text; a real S4 hibernation with wake timer produced
  Kernel-Power events 42/107, returned locked, removed `Z:` and preserved the
  pre-hibernation proof file after remount.
- [x] **Auto-close:** the access-bar menu offers 1, 5, 15, 30 or 60 minutes,
  or Off (default 30), stored without secrets in
  `.ciphersneaker-preferences.json`; invalid/oversized values fall back with a
  warning. It arms only after a successful unlock. It stops/joins background
  work, requires cleanup confirmation, tries to flush and unmount an active
  drive, then locks/wipes and exits. A job cleanup failure locks and stays open.
  A mount final-flush failure follows `lock_now`: it discards remaining dirty
  files, reports the count and stays locked/open. Tests cover every choice,
  arming/off, idle decision, active-mount success and failure. A sealed manual
  run exited after the one-minute threshold; another with a mounted file exited
  and preserved the file exactly after relaunch.
- [x] **Clipboard:** private copies publish three zero-DWORD opt-out formats
  (`ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeClipboardHistory`, `CanUploadToCloudClipboard`) plus text, clear
  all formats after 30 seconds or on lock, and retry on normal exit. The
  clipboard sequence is sampled after `CloseClipboard`, fixing an early defect
  where the guard cleared itself immediately. Manual sealed runs saw seven
  formats become zero at about 30 seconds and immediately on privacy lock.
  Limits (same-user readers, ignored opt-outs, forced termination) are in the
  access bar and README.
- [x] **Streaming and screen-sharing protection:** `WDA_EXCLUDEFROMCAPTURE` is
  applied to the main window and re-read every tick; loss hides UI, locks/wipes
  and requires confirmed reapply before unlock. `Ctrl+Alt+Shift+L` is a global
  privacy-curtain hotkey; a one-second display watch and display-change/resume
  notifications lock on topology/count change or query failure. Tests cover
  real affinity loss/restoration, topology classification, hotkey/message paths
  and snapshot changes. OBS 33.0.3 window capture of `CipherSneaker.exe` showed
  only a black window and cursor; the user's Discord screen-share test did not
  capture it. Zoom was declined and waived, not passed. Camera and external
  capture remain outside protection.
- [x] **Temporary files:** normal vault operations write ciphertext or public
  metadata, not plaintext, under TEMP. Production `temp_dir()` is only backup
  Test Recovery: it stages existing ciphertext and wrapped settings, verifies
  copies and removes the directory on normal completion/error/cancel. An
  abruptly killed process can leave an encrypted partial directory; there is no
  startup sweep for it. Vault Doctor report exports contain no names/content.
  Explicit export requires the plaintext warning before the native picker.
  File and tree staging uses `.ciphersneaker-export-*.tmp` next to the chosen
  destination. It is created empty, its NTFS volume serial/file index captured,
  then a versioned per-process journal is durably written under
  `%LOCALAPPDATA%\CipherSneaker\pending-cleanup\` before plaintext: DPAPI
  user-scope ciphertext of PID, process creation FILETIME, staging paths and
  identities. Publication writes/flushes/syncs a unique sibling, renames and
  flushes the directory. Every launch scans that per-user directory regardless
  of vault/CWD and also scans the vault folder for legacy journals. Cleanup
  requires an absolute owned basename, refuses reparse points, and for new
  versioned journals checks object identity so a replacement is not deleted.
  Only bounded old `.json` plaintext journals get compatibility parsing; `.dat`
  is never accepted as plaintext. Tests cover late file/tree errors,
  cancellation, encrypted journal content/tamper/forgery, identity replacement
  and unrelated files. Normal close now joins active work for every close and
  cancels with a warning if cleanup cannot be confirmed; worker panic also
  marks cleanup unknown. Practical sealed run: 64 MiB incompressible content
  through native WinFsp was exported once; a watcher then terminated the
  exporter while staging held 4,915,200 partial plaintext bytes, DPAPI journal
  present, final target absent. Relaunch from an unrelated directory removed
  staging and journal while preserving the completed export. Explicit plaintext
  staging/output, Windows cache, NTFS slack/journals, VSS/backup/cloud copies,
  Search, AV, thumbnails and native-dialog MRU are outside cleanup guarantees;
  a process kill does not prove power-loss durability on every device.
- [x] **Memory and the pagefile:** `SecretKey`/`MasterKey` prefer page-aligned
  `LockedBuffer`/`VirtualLock`; if Windows refuses a key lock they fall back
  silently to zeroizing ordinary memory. A growable `ProtectedBuffer` keeps
  logical length separate from allocation, tries `VirtualLock`, and on refusal
  uses tracked zeroizing fallback shown as a security-bar warning. Working-set
  quota is raised for a 256 MiB budget (more for larger single buffers).
  `ProtectedBuffer` covers AEAD/header/footer/block plaintext, decompressed
  block output, range reads, writer input and AEAD tag staging, editor text,
  numbered viewer text, raw PDF backing, decoded image RGBA and rendered PDF
  pixel sources, dirty/read-for-write mount bodies, notes drafts and all saved
  versions, recovery confirmation input and the credential fields. `ProtectedText`
  implements egui editing directly over it with in-place Unicode changes.
  Recovery preview is discarded on alarm. Hidden viewer/editor text, notes
  history/drafts and the password-change form are also DPAPI-sealed in place via
  `CryptProtectMemory` (`SAME_PROCESS`) and restored only by Show again;
  failure locks. A regression test verifies a sealed password form is replaced
  by the hidden panel instead of rendering closed memory and is restored on
  Show again. Other credential fields are pinned while open and cleared on
  close/lock but not DPAPI-sealed on alarm. Tests cover key/buffer pinning,
  edits/sealing, editor roundtrip, image/PDF preview storage and lock wipe.
  Limits: stock egui frame/undo/accessibility/font copies, image/hayro decoder
  and renderer scratch, GPU/DWM/driver caches, zstd compressor scratch, keyfile
  and recovery/TOTP provisioning use ordinary or zeroizing memory outside this
  ownership guarantee. `VirtualLock` does not exclude hiberfil/dumps; no normal
  interactive process can forbid its own memory image. Same-user readers and
  crash/cold-boot images are outside the claim.
- [x] **Stolen media:** static format/caller audit confirms `.vault` containers
  (headers, blocks, footers), `.csversions-*`, `.cswrite-*`/`.csdraft-*`, move
  journal, notes, inventory and backup payload/manifest/receipt are AEAD
  containers or authenticated sealed data. `.vault-config.json` holds wrapped
  keys/public KDF parameters/flags; `.vault-state.json` only attempt counters
  and time; preferences only auto-close; session lock only a PID. No plaintext
  master key, password, recovery code or decrypted file is deliberately persisted
  in vault artifacts. Cleanup journal is DPAPI-protected outside the vault and
  contains staging paths/identities only. Explicit exported plaintext, export
  crash staging, optional plaintext recovery TXT and keyfile are external copies
  by design. Real host tests earlier verified locked state and mount removal
  through display-off, S3 and S4. For normal logoff, the notification window
  handles `WM_QUERYENDSESSION`/`WM_ENDSESSION`, wakes the UI immediately and
  enters session lock. In a clean Windows 11 Sandbox a disposable vault was
  unlocked and an unsaved editor canary entered; the guest logged the session
  lock file present before `logoff.exe`, and the host observed the lock file
  absent immediately and after six seconds once the sandbox ended. This shows
  the application lock/release path ran, not that RAM images were erased.
  WinFsp is absent from the base sandbox, so active-mount logoff was not repeated
  there. No raw disk, registry/MRU, third-party cache or pagefile/hiberfil/dump
  image was examined or erased; older SSD blocks, filesystem journals, VSS,
  backups and cold-boot copies remain operator limitations. The disposable
  vault artifacts formerly under `target/release` were removed before packaging.

**Done when:** every item has been checked against a practical scenario, the
limitations are described in plain language, and no unfulfilled promises remain.
— Met for the practical baseline above.

### Stage C. A clear product and documentation

- [ ] **Public threat model and security notes (`SECURITY.md`).** README and
  ROADMAP contain the current technical model and limits, but no standalone
  plain-language public threat model has been published.
- [ ] **First-time vault creation and recovery understandable without technical
  articles; warn where to keep keyfile/recovery code.** Progress: the saved-copy
  confirmation replaced the old self-attestation. Reveal, Copy or successful
  TXT save starts a 30-second timer; Copy waits until the private clipboard has
  cleared. The code hides, and the canonicalized input (case/space/hyphen
  insensitive) must match before Create/Save enables for setup and reset. Unit
  tests cover gating, wrong and correct input, and refusal before confirmation.
  A manual sealed-build UI walkthrough exercised this flow. Broader onboarding
  and explanatory wording remain.
- [ ] **Plain-language protection status and confirmations.** The security bar
  already reports integrity, capture state/warnings, hibernation/pagefile,
  clipboard, display watch, policy fallback and session/notification failures;
  export and recovery confirmation flows exist. A complete user-facing status
  for every protection and all dangerous actions (notably deletion/show flows)
  is not yet documented and reviewed.
- [ ] **Documentation/hints for real-world scenarios and fewer settings.** The
  technical documentation is current, but a user-level guide covering section 3
  without developer details and a defaults/settings simplification pass remain.

**Done when:** a new user can create a vault, add files, make a backup and
understand the protection boundaries without a developer.

### Stage D. Readiness for the 1.0 release

- [ ] **Automated primary-scenario tests and manual matrix on supported Windows
  10/11; separate optional WinFsp check.** Progress: 145 automated tests pass,
  including native WinFsp on the host and WinFsp 2.2.26323 in a clean Windows 11
  Sandbox; Windows 10 and the full final manual matrix remain.
- [ ] **Dependency audit in CI.** CI runs fmt/clippy/tests/rustdoc/release build
  and uploads the sealed artifact; `cargo-audit`/`cargo-deny` is not configured.
- [ ] **Reproducible builds and Authenticode signing.** Not implemented; the
  current exe has only the self-hash trailer and is uploaded as unsigned CI
  artifact, not a release.
- [ ] **Release signing key, detached signatures and SHA-256 checksums outside
  the repository; release notes.** Signing helpers exist, but no release key,
  signature or release checksum set is present. CI emits a per-run checksum for
  its artifact only; no stable release exists.
- [ ] **Upgrade compatibility and restore on a new computer.** Backup restore is
  tested; an explicit upgrade compatibility policy/matrix for every persisted
  format is not complete.
- [ ] **Independent external security review and remediation.** Not performed;
  README prominently discloses this.
- [ ] **Format test vectors and freeze `FORMAT.md` v1.** A passing frozen
  length/SHA vector regression exists. It calls production HKDF/metadata
  serialization helpers and is not a fully independent reference assembly;
  stronger independent vectors and the release-time format freeze remain.

**Done when:** stages A–C are complete, independent review has passed, the format
is frozen, and released files can be verified against source and signature.

## 6. Deliberately outside 1.0

- Decoy passwords, panic passwords, plausible deniability and hidden volumes.
  The existing **Panic Lock** is only an immediate lock/discard-pending-writes
  action, not destruction or a decoy mechanism.
- Hiding container sizes and normalising file timestamps.
- Deep cleaning of GPU textures, driver caches and DWM previews.
- Certification profiles and standards such as NIST SP 800-88, NIST SP 800-132
  and CNSA 2.0.
- New ciphers (AES-256-GCM), key exchange, hardware factors and federation.
- Cloud sync, mobile and other platforms, browser extensions and plugins,
  full-disk encryption and hidden operating systems.
- Background deletion of large folders and complex enterprise access policies.

These ideas are preserved in [IDEAS.md](IDEAS.md) and [RESEARCH.md](RESEARCH.md);
they are not release blockers.

## 7. After 1.0

Only after a stable release and separate design work:

- **Elevated-risk mode:** decoy/panic passwords, metadata concealment and
  extended memory protection with an honest warning that coercion and seizure
  are not guaranteed safe.
- **Technical evolution:** an additional cipher with validated nonces, encrypted
  sharing/hardware factors, background cleanup of large folders and safe
  sharing of one chosen file.
- **Research and certification:** NIST SP 800-88 Rev. 2, NIST SP 800-132,
  CNSA 2.0 and deeper GPU-memory protection. These are research topics, not
  promises.

## 8. How we work

1. Define the real-world scenario and desired behavior, then build a minimal
   slice, add tests and verify it practically.
2. Priority: data loss/corruption → secret leakage → broken primary scenarios →
   inconvenience → new capabilities.
3. Every feature needs success/error tests, a clear user message and an honest
   limitation.
4. Do not add networking, telemetry, new cryptographic schemes, certification
   claims or paranoid modes by default without an explicit decision.
5. Before finishing a change run formatting, clippy and the complete test suite;
   report unverified areas separately.

This file is the single active plan. When direction changes, this file is
updated; the idea archives must not become a second plan.
