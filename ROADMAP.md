# CipherSneaker — unified development plan

This is the project's active plan and the single source of truth for what we do
before 1.0 and in what order. [IDEAS.md](IDEAS.md) is an archive of deferred
ideas; [RESEARCH.md](RESEARCH.md) contains research notes. Neither is a release
commitment.

**Status (2026-12-24, Stage C and follow-up implemented):** Stages A and B are
complete for the practical baseline described below. Stage C and the post-C
usability/guardian/audit follow-up are complete in the working tree with
host-side automated checks. Stages D and E are open. There is no tagged stable
release and the format is not frozen yet.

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
The 1.0 scope includes four explicitly selected capabilities: established
streaming-encryption design, AES-256-GCM, filesystem metadata concealment and
background deletion of large folders. They are implemented in the current
working tree; requirements and evidence are in Stage C.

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

**Stage C is complete in the working tree.** The writer now emits pre-release
container format version 2 with an authenticated final-block marker,
suite-specific nonce layouts, authenticated canonical size-class padding and
fixed external file timestamps. Suite 1 (XChaCha20-Poly1305) remains the
default; suite 2 (AES-256-GCM) is selectable for new files. Earlier pre-release
v1 containers are intentionally not read: there is no compatibility or
migration layer before 1.0. Large-folder deletion runs in the background with
progress and between-file cancellation; lock/close join it. Suite 2 is the
only new cipher; no speed claim is made. D and E remain open.

**Post-C follow-up and its second UI feedback pass are complete in the working
tree.** The Text Editor paints visible logical line numbers in a non-selected
gutter and shares a black code canvas with Secure Viewer text. Import TTL
accepts compound durations (`2d 3h 10s`) or local calendar dates and supports
per-file overrides in the preview. `Win+Shift+S` from CipherSneaker's
foreground context is detected immediately via the chord as well as its later
clipboard image; unrelated background screenshots remain untouched. The
coloured guardian bar exposes protection health, processes, last observation
and advice. The bounded encrypted Audit Log remains viewable from the toolbar.
The app follows the Windows light/dark app theme live and stores an explicit
System/Light/Dark choice; semantic colours, alert fills and panel backgrounds
adapt. Initial recovery-code setup is two-phase: show/save once, then a
verification-only screen with no code and no reveal/copy/save buttons. D and E
still remain open.

**Follow-up viewer pass is complete in the working tree.** Unknown binary
entries now open in a read-only, authenticated range-read **HEX viewer**, and
the explorer offers **HEX** explicitly for any file. Text/source previews add
Auto-detect plus manual UTF-8, Windows-1251, CP866, KOI8-R, KOI8-U,
Windows-1252 and UTF-16 LE/BE decoding. The original encrypted bytes are never
rewritten by viewing; the editor remains UTF-8-only. Image-format expansion,
archive-tree browsing and Kuznyechik remain unimplemented by user priority.

**Explorer loading follow-up is complete in the working tree.** Post-unlock
entry scanning no longer authenticates every container header on the UI
thread. A background job reports per-file progress and a percentage, while the
same worker performs the existing expired-entry purge. Periodic scans are
delayed when fast, stay hidden over open viewers/editors, and adapt their
interval after slow scans.

**Stage D is open.** There is no standalone public threat model yet, and
ordinary-user documentation, plain-language status and confirmations are not
complete. The initial recovery-code confirmation UX is now two-phase and
covered by host checks, but the broader stage is not done and must cover the
Stage C capabilities.

**Stage E is open.** CI runs formatting, clippy, tests, rustdoc, a sealed
Windows release build and uploads that build as a GitHub Actions artifact for
14 days; it is not a signed release. Dependency auditing, reproducible signed
builds, a Windows 10/11 manual matrix, upgrade proofs, an independent review and
format freeze remain open.

### Last verified code build

On 2026-12-25, after Stage C, the post-C follow-up, the second UI feedback
pass, the HEX/encoding viewer pass and the explorer-loading pass, the working
tree passed:

- `cargo fmt --all -- --check`;
- `cargo clippy --all-targets --locked -- -D warnings`;
- `cargo test --locked`: **180 passed** (133 library, 9 auth, 9 crypto,
  1 power-notification, 6 Stage C format/data-metadata/background-deletion
  integration, 20 vault-format integration, 2 independent v2 vectors; no
  failures or ignored tests);
- `cargo audit`: no vulnerability advisories; three `unmaintained` warnings for
  transitive `zbus_names`, `zvariant` and `zvariant_derive` dependencies;
- `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked`.

These are host automated checks. The historical Stage A/B manual evidence
below was produced with earlier builds and is not re-labelled as Stage C
evidence. A fresh local optimized build of the explorer-loading pass was
sealed at `target/progress-pass/release/CipherSneaker.exe`: 13,952,040 bytes,
SHA-256
`843c360d6788ec57271408f003c4724b3059f82875d6a429b11562ea729eb2e0`.
The running `target/followup/release/CipherSneaker.exe` was deliberately left
untouched during that build. The new artifact is unsigned, is not a signed
release, and was not copied over `Documents\CipherSneaker.exe`.
The editor gutter, TTL expression/per-file controls, guardian hover report,
audit viewer, screenshot context, theme switching, verification-only recovery
screen, HEX viewer, legacy text decoding and background explorer loading
passed host automated checks, but no fresh interactive GUI walkthrough was
performed in this pass; those checks remain for the D/E manual matrix. The
repository has no independent security review yet.

## 5. Stages before 1.0

The stages set priority order; they do not forbid parallel work. The four
Stage C capabilities are explicitly in 1.0 scope; data safety and honest
verification still outrank feature delivery.

### Stage A. Reliable core and data preservation

- [x] **Primary scenarios:** manual host run covered creation, unlock, new text,
  viewing, search, editing, history restore, backup/verify/Test Recovery/restore
  in a fresh instance, deletion, export, write-failure retry and mount. The
  clean Windows 11 sandbox run covered the automated scenarios and app startup;
  drag-and-drop was automated rather than a manual sandbox gesture. Windows 10
  manual coverage is still a Stage E item.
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

### Stage C. Selected capabilities for 1.0 — container and lifecycle work

**Status: complete in the working tree (2026-12-24).** These four items were
explicitly moved from deferred ideas and research into pre-1.0 scope and are
now implemented with host-side automated verification. Interactive GUI
walkthrough, Windows 10/Sandbox proof and independent review remain release
work under Stages D/E; they are not claimed here.

- [x] **Streaming encryption aligned with established designs.** The previous
  container already splits plaintext into 64 KiB AEAD blocks with per-block
  nonces, an authenticated footer and an end-to-end plaintext hash; this is not
  a greenfield introduction of chunking. Review that construction against the
  published designs of age STREAM, Google Tink Streaming AEAD and the AWS
  Encryption SDK. Record the chosen model, the exact properties imported and
  every deviation. Settle chunk and final-chunk handling, nonce construction
  and uniqueness (including random access), AAD binding to the file, suite,
  header and record order, and detection of truncation, reordering,
  duplication, appended data and cross-file block substitution. Produce an
  explicit format decision, independent vectors and regression tests for those
  failure paths. **Done:** the specification records the adopted
  properties and deviations from age, Tink and AWS in `FORMAT.md`. Version 2
  adds a cryptographically authenticated final-block flag, suite-specific
  counter nonces and an authenticated padding length. Regression tests cover missing,
  unexpected and unknown flags, every truncation and byte flip, reordering,
  appended/duplicated footers, cross-file splicing and range reads. Two
  independent v2 vectors (direct HKDF and literal framing) pass. Earlier
  pre-release v1 containers are rejected as invalid magic by design.
- [x] **AES-256-GCM as suite 2.** Add it as a selectable authenticated cipher
  for new files, keep suite 1 readable and writable, and retain suite 1 as the
  default unless a separate decision changes it. Design nonce allocation for
  all header, block and footer uses without reuse, account for the different
  nonce size in the prefix layout, and bind the suite into authenticated
  context and key derivation. Cover header, block, footer, random access,
  export, history and backup paths; add independent suite-1/suite-2 vectors and
  tamper, cross-suite and unknown-suite tests. Do not claim a speed benefit
  without a measured benchmark. **Done:** suite 2 is selectable in the New
  files preference and is used for imports, directory markers, editor saves
  and Work Session writes; suite 1 remains the default. The 12-byte nonce
  slots, zeroed unused bytes, HKDF suite labels, header/block/footer
  roundtrips, random access, wrong-key, downgrade and unknown-suite paths are
  tested. No speed claim was added.
- [x] **Metadata concealment.** The encrypted header already hides names,
  paths, sizes, types and internal times, and physical container names are
  random. An observer can still see those containers, their count, their exact
  sizes and filesystem timestamps. Add authenticated padding under a documented
  size-class policy and normalise externally visible filesystem timestamps for
  live containers. Audit history, drafts, journals, notes, backups and cleanup
  artifacts and state which of them this policy covers. Padding must preserve
  the authenticated original size and exported bytes, work with range reads and
  be rejected when modified, truncated or ambiguous. Test every class boundary,
  including empty files, and the practical timestamp behaviour on NTFS. Keep
  honest limits: existence and count, the size class and total disk usage,
  appearance/disappearance timing, filesystem allocation, journals, shadow
  copies, backups and explicit exports can still reveal information. This is
  not plausible deniability or a promise to hide that a vault exists.
  **Done:** every v2 container is padded to the documented class schedule
  (4 KiB powers of two through 1 MiB, then 256 KiB steps, authenticated
  maximum below 512 KiB). Both suites, empty files, class boundaries,
  canonical/rejected padding lengths and tampering are tested. Published
  vault-format artifacts are stamped `2000-01-01T00:00:00Z` before rename on
  NTFS and the creation, access and write times are checked. README/FORMAT
  list the uncovered public settings, directories, coarse size buckets,
  activity, filesystem and external-copy leaks.
- [x] **Background deletion.** Move the current container-deletion work —
  best-effort zero-overwrite, flush, sync and unlink of each container, plus
  unlinking its history sidecars — off the UI thread. Show progress, allow
  cancellation only between files, and report partial success and every failed
  target accurately. Define which concurrent operations are refused or
  serialised, and make lock, close, auto-close and shutdown account for an
  active deletion so no worker keeps mutating after lock or exit. Test success,
  per-file errors after partial progress, cancellation, directory markers,
  history removal, read-only mode and the lock/close paths. The existing
  best-effort erasure limits remain unchanged: neither background work nor a
  progress bar makes SSD, snapshot or backup erasure guaranteed. **Done:**
  deletion runs as a single cancellable worker job, reports progress per
  overwritten live container and counts every failed target. Tests cover
  partial failure followed by success, cancellation before start and only
  after a complete file, progress totals, history unlink behaviour (existing
  version tests), read-only guards and locking while a deletion is active.
  Lock/close wait for the worker; a worker panic produces a
  deletion-specific warning. Active mount and another background job refuse
  a new deletion.

**Done when:** all four capabilities are implemented and covered by success and
error tests, the streaming/AES/padding changes are reflected in `FORMAT.md` and
independent vectors, deletion remains safe across cancel and lifecycle paths,
and user-facing documentation states the new behaviour and remaining limits. —
Met in the working tree by automated host checks listed below; no independent
external review, manual Windows 10/11 matrix or signed release is claimed.

### Post-C follow-up. Usability, contextual guardian and audit history

- [x] **Text editor line numbers.** Logical line numbers are painted from the
  actual egui galley rows into the left gutter, so wrapped visual rows do not
  become new logical lines and trailing/empty lines are counted. The first
  implementation clipped the numbers to the inner text rect (which excludes
  the gutter); they are now clipped to the full widget rect, use fixed light
  gutter text on the shared black code canvas, and are visible in both themes.
- [x] **Flexible TTL and per-file overrides.** The default and each preview file
  accept compound whole-number durations (`2d 3h 15m 10s`, also full unit
  words) or local-calendar dates (`YYYY-MM-DD HH:MM[:SS]`, date-only end of
  day, dotted day-first form). Blank inherits, `0`/`never` disables expiry for
  that file. Days/hours/minutes/seconds combine; invalid dates/times, past
  dates and overflow are rejected. Directory markers follow the batch default.
  Tests cover every unit, mixed expressions, date parsing and per-file
  inheritance/overrides.
- [x] **Contextual screenshot alarms, including `Win+Shift+S`.** The monitor
  records a clipboard image only when the clipboard sequence changes. It alarms
  and clears in CipherSneaker's foreground context, and also when the
  `Win+Shift+S` chord is observed there; the pending capture context survives
  the snipping overlay taking foreground long enough to associate its new
  clipboard image (60 s bound). Background screenshots from other apps remain
  ignored and their clipboard content untouched. Pure tests cover PrintScreen,
  the Win+Shift+S chord, clipboard ownership and background classification.
- [x] **Useful guardian status.** Hovering the coloured bar shows capture
  protection health, monitor health, alarm state, last observation and its
  disposition, capture-tool risk, sorted unique running process names, last
  process scan time, private clipboard state and targeted advice. Process
  inventory stays in session memory only. The monitor records the complete
  process inventory in addition to its risk-filtered capture subset.
- [x] **Encrypted local Audit Log.** `.ciphersneaker-audit-log` is a bounded
  (500-entry) encrypted archive under an HKDF-derived subkey. It records
  successful unlock/lock, selected background operation starts and results,
  deletion scheduling/results, document saves, export starts, screenshot
  alarms, preference changes and user clears. The toolbar opens a newest-first
  viewer with confirmed clear and explicit damaged-log reset. It excludes
  keystrokes, credential/password/recovery material, file and clipboard
  contents, previews, failed unlock attempts and ignored background captures.
  It is not tamper-proof, is not a backup, and is not included in backups.
  Unit tests cover encrypted roundtrip, wrong-key rejection, bounded retention
  and reload. README explains its useful purpose and limits.
- [x] **Secure Viewer and editor code canvas.** Secure Viewer text now sits on
  the same fixed black padded surface with light monospace text as the editor,
  independent of the surrounding window theme.
- [x] **Theme adaptation.** The forced dark visuals were removed. Preferences
  store System (default), Light or Dark; **Theme** applies it immediately.
  System follows Windows and live theme changes through egui. All semantic
  warning/error/success/info text, panel backgrounds and alert panel fills are
  theme-aware; only the guardian's coloured status strip and fixed code
  canvases keep intentional fixed colours. Unit tests cover theme preference
  roundtrip and explicit Light/Dark switching.
- [x] **Verification-only recovery confirmation.** Initial setup now shows a
  one-time **Save recovery code** screen with Copy / Save as TXT and an
  explicit continue button. The following screen contains only the
  verification input (and TOTP confirmation when enabled), no recovery code
  text and no reveal/copy/save buttons. Returning to the password step discards
  that code and generates a new one. The separate recovery-reset flow retains
  its existing timed-reveal protection.

### Viewer pass. HEX fallback and legacy text encodings

- [x] **Read-only HEX viewer.** Any explorer file has an explicit **HEX**
  action; unknown binary previews automatically fall back to it, while a
  UTF-8/BOM-labelled UTF-16 unknown extension still opens as text. The viewer
  uses authenticated 4096-byte range-read pages, zero-padded offsets, grouped
  hex bytes, and an ASCII column with `.` for non-printable bytes and spaces
  for unused trailing columns. Previous/Next page, byte-range labels and
  decimal or `0x`-hex offset jumps are available. Text is non-wrapping,
  read-only and non-selectable. The page is stored in `ViewerText` protected
  storage and joins text in screenshot-alarm hiding/DPAPI sealing and
  **Show again** unsealing. Unit tests cover exact formatting, offsets,
  invalid/out-of-range input, and encrypted multi-page binary reads.
- [x] **Legacy and Unicode text decoding.** Text viewer pages can be decoded as
  UTF-8/ASCII, UTF-16 LE/BE, Windows-1251, CP866/IBM866, KOI8-R, KOI8-U or
  Windows-1252, selected by Auto-detect or manually in the viewer. Detection
  uses BOM/valid-UTF-8 checks first and the maintained `chardetng` statistical
  detector for text-declared legacy files; decoding uses `encoding_rs`.
  Legacy auto-detection is intentionally not applied to unknown binary
  extensions. Page boundaries do not split UTF-8 sequences or UTF-16 surrogate
  pairs, UTF-8/UTF-16 BOMs are consumed on the first page, and original bytes
  stay unchanged. Tests cover each listed Cyrillic encoding, UTF-8/UTF-16 BOMs,
  cross-page surrogate pairs, odd trailing UTF-16 bytes, invalid page
  boundaries and encrypted Windows-1251 text end to end. README documents
  heuristic and BOM-less limitations.

### Explorer loading pass. Responsive unlock with progress

- [x] **Off-thread entry scan.** Unlock enumerates regular `.vault` candidates
  on the UI thread, then a single background loading job authenticates each
  encrypted header using an `Arc<MasterKey>`. Sorting, error counting and the
  existing expired-entry purge run off-thread too; only complete results are
  published, and cancellation/panic publishes no partial list. The master key
  is not copied into a new plaintext representation and damaged-file details
  remain private counts. Job tests cover ordering, every candidate advancing
  progress, damaged/unreadable counting, cancellation and the visibility rule.
- [x] **Real progress and responsive UI.** The loading panel shows a spinner,
  `done / total files`, percentage progress bar and a finalizing message while
  the UI event loop remains responsive and repaints. Initial unlock shows it
  immediately; ordinary refreshes delay visibility by 150 ms to avoid flashing
  on small vaults and never overlay a private viewer/editor. Delayed jobs wake
  the UI for polling. Periodic refresh waits from 3 to 120 seconds based on
  the previous scan duration. Initial Work/Read mode auto-mount is deferred
  until the loaded list is applied, preserving prior unlock behavior.

### Stage D. A clear product and documentation

- [ ] **Public threat model and security notes (`SECURITY.md`).** README and
  ROADMAP contain the current technical model and limits, but no standalone
  plain-language public threat model has been published.
- [ ] **First-time vault creation and recovery understandable without technical
  articles; warn where to keep keyfile/recovery code.** Progress: initial setup
  uses a one-time save screen followed by a verification-only screen with no
  recovery code and no reveal/copy/save buttons; going back discards the code.
  The canonicalized input (case/space/hyphen insensitive) must match before
  Save enables. The separate recovery-reset flow keeps the timed reveal and
  wait. Unit tests cover wrong/correct input and refusal before confirmation.
  Broader onboarding and explanatory wording remain.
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

### Stage E. Readiness for the 1.0 release

- [ ] **Automated primary-scenario tests and manual matrix on supported Windows
  10/11; separate optional WinFsp check.** Progress: 165 automated tests pass,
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
- [ ] **Format test vectors and freeze `FORMAT.md` v2.** The current v2
  candidate has independent length/SHA vectors for both suites that derive
  keys directly with HKDF, write framing literally and use deterministic
  padding. Remaining: literal metadata JSON bytes and additional independent
  implementations, final review of the frozen bytes, and the release-time
  document freeze.

**Done when:** Stages A–D are complete, independent review has passed, the
format is frozen, and released files can be verified against source and
signature.

## 6. Deliberately outside 1.0

- Decoy passwords, panic passwords, plausible deniability and hidden volumes.
  The existing **Panic Lock** is only an immediate lock/discard-pending-writes
  action, not destruction or a decoy mechanism.
- Deep cleaning of GPU textures, driver caches and DWM previews.
- Certification profiles and standards such as NIST SP 800-88, NIST SP 800-132
  and CNSA 2.0.
- Additional ciphers beyond the selected AES-256-GCM suite, key exchange,
  hardware factors and federation.
- Cloud sync, mobile and other platforms, browser extensions and plugins,
  full-disk encryption and hidden operating systems.
- Complex enterprise access policies.

These ideas are preserved in [IDEAS.md](IDEAS.md) and [RESEARCH.md](RESEARCH.md);
they are not release blockers.

## 7. After 1.0

Only after a stable release and separate design work:

- **Elevated-risk mode:** decoy/panic passwords and extended memory protection
  with an honest warning that coercion and seizure are not guaranteed safe.
- **Technical evolution:** additional ciphers with validated nonces, encrypted
  sharing/hardware factors and safe sharing of one chosen file.
- **Research and certification:** NIST SP 800-132, CNSA 2.0 and deeper
  GPU-memory protection. These are research topics, not promises.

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
