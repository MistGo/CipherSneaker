# CipherSneaker Security and Architecture Audit

## Scope and method

This report covers the current repository after the security-remediation pass and
the addition of the Kuznyechik-MGM cipher suite. The audit read `README.md`,
`FORMAT.md`, the Rust source tree, tests, CI configuration and the relevant
local dependency sources. Superseded planning documents are kept outside the
working documentation tree in the ignored `.archive/` directory. The threat
model includes another process running as the same user, replacement of files
in a user-writable vault directory, malformed WinFsp input, Windows
power/session transitions, worker cancellation and process termination.
Windows administrators, attached debuggers, pre-existing memory dumps,
hibernation images already written before a lock and physical recovery of SSD
cells remain outside the guarantees available to this application.

The source changes described below are part of the remediation and follow-up
work. All new documentation and comments are in English.

## Verification

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --all-targets -- -D warnings` | Passed |
| `cargo check --all-targets` | Passed |
| `cargo test --locked` | Passed, 138 library tests and 50 integration/doc tests (188 total) |
| `$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --locked` | Passed |
| `cargo audit` | Failed on transitive `zbus 5.19.0` (`RUSTSEC-2026-0724`); three unmaintained transitive crates also reported |

The full test suite passed locally on 2026-12-28 after restoring the Medium
integrity level on `target`, which prevents low-integrity inheritance from
blocking temporary-file and protected-memory tests. The run includes the
protected-memory, cancellation, DLL-loader, UTF-16 boundary, hard-link, WinFsp,
Kuznyechik-MGM RFC 9058, and vault-format regressions. `cargo audit` is not a
clean result until the transitive `zbus` advisory is resolved or reviewed.

## Remediation summary

* Dynamic protected-buffer allocations now have fallible constructors and propagate allocation, sealing, overflow, and I/O errors through crypto, vault-format, mount, preview, and editor paths.
* Secure deletion, version hashing, move-journal hashing, and source encryption now validate and use one regular-file handle. Windows deletion uses `SetFileInformationByHandle` on that handle, removing the path re-lookup race. History is removed only after the live container is deleted successfully.
* WinFsp loading uses only absolute Program Files candidates and `LoadLibraryExW` search flags that exclude the current working directory. WinFsp variable-length FFI records use aligned storage.
* Process mitigation policies are applied during app initialization before
  application workers or optional WinFsp use. Startup fails when a required
  policy cannot be enabled.
* Every egui text edit clears its persistent undo history immediately after rendering. This covers passwords, recovery codes, TOTP fields, backup credentials, the editor, and Secure Notes.
* Emergency notifications are drained before other UI work. `WM_QUERYENDSESSION` and `PBT_APMQUERYSUSPEND` are denied until the lock tick stops workers, unmounts WinFsp, and clears private state. This prevents Windows from completing a transition during the cleanup window.
* Secure deletion checks cancellation between overwrite chunks, so a lock or user cancellation does not wait for an entire large file.

## [CRITICAL]

### No critical cryptographic break found

No unauthenticated decryption path, nonce reuse under ordinary rewrite operations, or cross-file splicing attack was found in `src/crypto.rs`, `src/vault_format/`, `src/integrity.rs`, or `src/auth/`. The authenticated header, block records, footer, and plaintext hash continue to reject reordering, truncation, appended records, and cross-file block substitution.

## [HIGH]

### H-01 — WinFsp DLL search could load a current-directory DLL — fixed

**Location** `src/mount/winfsp.rs:414-449`, `winfsp_library_candidates` and `load_winfsp_library`.

The old loader tried the relative name `winfsp-x64.dll` before the Program Files installation. A writable working directory could therefore provide a DLL whose initializer executed inside CipherSneaker.

**Fix**

The relative candidate was removed. Candidates now come only from absolute `%ProgramFiles(x86)%\\WinFsp\\bin\\winfsp-x64.dll` and `%ProgramFiles%\\WinFsp\\bin\\winfsp-x64.dll` paths. Loading uses `libloading::os::windows::Library::load_with_flags` with `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`.

```rust
let result = unsafe {
    WindowsLibrary::load_with_flags(
        &candidate,
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    )
};
```

The regression `mount::winfsp::tests::winfsp_loader_never_considers_a_working_directory_dll` asserts that no relative candidate is returned.

### H-02 — Suspend and session shutdown could outrun the asynchronous lock — fixed with transition denial

**Location** `src/win_security.rs:613-739`, `request_for_message` and `session_notification_window_proc`; `src/app/session.rs:20-35`, `CipherSneakerApp::tick`.

The old window procedure only recorded an atomic request and asked egui to repaint. A power or logoff transition could continue before the next UI frame stopped jobs and released the mount.

**Fix**

The window procedure now records `PBT_APMQUERYSUSPEND` and `WM_QUERYENDSESSION` and returns a deny result for those query messages. Windows cannot complete the transition until the application has processed the request. `CipherSneakerApp::tick` consumes the request before capture checks, display refreshes, or any other private-data operation, then calls `lock_now`. The lock path stops I/O, joins or cancels the active job, releases WinFsp, clears caches, and drops key owners.

```rust
let deny_transition = message == WM_QUERYENDSESSION
    || (message == WM_POWERBROADCAST && wparam.0 == PBT_APMQUERYSUSPEND as usize);
// ... record and wake the UI ...
if deny_transition {
    LRESULT(0)
} else {
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}
```

This is deliberately fail-closed. A user or Windows can retry the transition after the lock tick completes. `WM_ENDSESSION` itself cannot veto a transition, so the preceding query is the security gate. Existing session-lock tests and the new query mapping assertion cover this behavior.

### H-03 — egui undo history retained plaintext copies — mitigated and bounded

**Location** `src/ui.rs:40-54`, `secure_text_edit` and `clear_text_edit_history`; all `TextEdit` call sites in `src/ui.rs`, `src/app/daily.rs`, and `src/app/backup.rs`; editor multiline rendering in `src/ui.rs::editor_panel`.

egui 0.38 stores undo snapshots as `(CCursorRange, String)`. The old code left those snapshots in `Context` memory after a password, recovery code, note, or editor buffer was cleared.

**Fix**

Every single-line field now goes through `secure_text_edit`, which renders the widget and immediately clears its `TextEditState` undoer. The multiline editor and Secure Notes call the same clearing helper after `show`. This removes persistent undo snapshots while retaining the existing protected application buffers.

```rust
pub(crate) fn secure_text_edit(
    ui: &mut egui::Ui,
    edit: egui::TextEdit<'_>,
) -> egui::Response {
    let response = ui.add(edit);
    clear_text_edit_history(ui.ctx(), response.id);
    response
}
```

egui may still create a short-lived current-frame string, IME/preedit data, accessibility requests, renderer text, or clipboard data. Those dependency-level copies are documented as an architecture limitation below. The persistent multi-frame undo retention identified in the audit is removed.

### H-04 — protected-buffer allocation failures could become false success or panic — fixed

**Location** `src/protected.rs:25-330, 470-530`, `ProtectedBuffer::try_zeroed`, `try_from_slice`, `resize`, `extend_from_slice`, `insert`, the `aead::Buffer` implementation, and `Write::write`; dynamic call sites in `src/crypto.rs`, `src/vault_format/`, `src/mount/`, and `src/app/`.

The old implementation ignored `try_reserve_exact` failures and could report a successful write even though no bytes were appended. A memory-pressure failure could then cause a panic or invalid AEAD output.

**Fix**

`ProtectedError` now distinguishes allocation failure, sealed storage, and length overflow. Dynamic constructors and mutators return `Result`. Logical length changes happen only after capacity and copying succeed. The AEAD buffer maps failures to `aead::Error`, and `Write::write` returns an I/O error instead of claiming all bytes were written. Checked arithmetic rejects overflow.

```rust
pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), ProtectedError> {
    if self.is_sealed() {
        return Err(ProtectedError::Sealed);
    }
    self.reserve_additional(bytes.len())?;
    // copy and update self.len only after the backing range is available
    Ok(())
}
```

The legacy infallible `zeroed` and `from_slice` wrappers now call `handle_alloc_error` on an unrecoverable OOM. They never construct a buffer with a logical length larger than its allocation. All untrusted or file-sized production paths use the fallible constructors. Regression tests cover zero-length construction, an impossible allocation, and mutation rejection after sealing.

### H-05 — path-based file TOCTOU could redirect overwrite or journal hashing — fixed

**Location** `src/vault_format/mod.rs:898-980`, `open_regular`, `secure_delete_file_with_progress`, and `delete_open_file`; `src/versions.rs:42-88`, `regular`, `digest`, and `decode`; `src/storage/transactions.rs:45-62`, `digest`; `src/vault_format/writer.rs:368-385`, `encrypt_file_with_options`.

The old code checked `symlink_metadata` and then opened the path again. A concurrent reparse-point or symlink replacement could make the second operation target another object.

**Fix**

The new helper opens the object once with `FILE_FLAG_OPEN_REPARSE_POINT`, shared read/write/delete access, and explicit regular-file checks on the resulting handle. Secure overwrite, flush, and deletion operate on that same handle. Windows deletion calls `SetFileInformationByHandle(FileDispositionInfo)` rather than resolving the path again. Version and move-journal hashing read from one opened handle, and source encryption receives the validated handle directly.

```rust
let mut file = open_regular_for_update(path)?;
// validate file.metadata() and reparse attributes
// overwrite, flush, sync, and delete this handle
delete_open_file(file, path)?;
```

This removes the directory-entry substitution window from the sensitive operations. The helper also rejects reparse-point attributes before any overwrite.

### H-06 — process mitigations were implemented but never applied — fixed

**Location** `src/main.rs` and `src/win_security.rs`, `apply_process_mitigations`.

The dynamic-code and extension-point policies existed but were not invoked,
leaving the process without the intended hardening during application startup.

**Fix**

The native application callback calls `apply_process_mitigations` before the
CipherSneaker application object and its workers are created. It fails closed
if either required policy is unavailable. The native event loop and renderer
are created by `eframe` before this callback, so the policy is not described as
a guarantee over every dependency initialization step.

```rust
let mitigations = apply_process_mitigations();
if !mitigations.all_applied() {
    eprintln!("Required process mitigations are unavailable");
    return Err("required process mitigations are unavailable".into());
}
```

The existing mitigation-structure regression remains in place.

### H-07 — byte vectors were cast to aligned WinFsp structures — fixed

**Location** `src/mount/winfsp.rs:515-565`, `build_default_security_descriptor`, and `src/mount/winfsp.rs:1116-1220`, `cb_read_directory`.

The old code cast `Vec<u8>` storage directly to `TOKEN_USER` and `FspFsctlDirInfo`. `Vec<u8>` guarantees one-byte alignment, so the casts were not sound for structures requiring stronger alignment.

**Fix**

The token buffer and variable-length directory record now use `Vec<u64>` backing storage. Bytes are exposed only as a bounded byte slice, while the structure pointers remain at u64 alignment. Existing size assertions remain for the ABI layouts, and all FFI pointer use retains explicit safety comments.

## [MEDIUM]

### M-01 — history was deleted before the live container — fixed

**Location** `src/versions.rs:217-235`, `delete_with_progress`.

The old order removed `.csversions-*` first. A later access, overwrite, sync, or unlink failure destroyed recovery history while the live container still existed.

**Fix**

The live container is securely overwritten and unlinked first. The history sidecar is removed only after that succeeds, using the same regular-handle validation and handle-based unlink helper.

### M-02 — UTF-16 bound check read before checking the limit — fixed

**Location** `src/mount/winfsp.rs:485-500`, `wide_to_string`.

The old loop dereferenced `pointer.add(length)` and checked the 32,768-unit limit afterward. A malformed string without a terminator could therefore read one unit beyond the permitted range.

**Fix**

The loop checks `length < 32_768` before dereferencing and returns `None` when no terminator appears within the bound. Regression tests cover the largest accepted string and the first rejected length.

### M-03 — long secure deletion could delay cancellation — fixed for overwrite work

**Location** `src/vault_format/mod.rs:962-980`, `secure_delete_file_with_progress`; `src/versions.rs:217-230`, `delete_with_progress`; and `src/app/jobs.rs:539-580`, `delete_targets_with_hook`.

The old callback reported progress but could not stop a large overwrite. A panic lock or user cancellation had to wait for the complete file.

**Fix**

The progress callback now returns `io::Result<()>` and runs after each overwrite chunk. The deletion job checks cancellation at that boundary, reports an interrupted operation, and does not start subsequent files. The regression suite verifies that a canceled three-file deletion fully removes the first file only and leaves later files untouched.

Image/PDF decoders and the final `JoinHandle::join` remain synchronous operations. They are bounded by the existing job lifecycle and are called only after the transition query has been denied. A future bounded decoder timeout would further improve UI responsiveness, but the secure-overwrite cancellation gap is closed.

### M-04 — `ACTIVE_API` could remain set after an early WinFsp error — fixed

**Location** `src/mount/winfsp.rs:1362-1460`, `WinFspDriver::mount`.

The old code set the global API before choosing a drive letter and ignored a poisoned context mutex. An early `?` or missing context could leave a stale API or start a filesystem whose callbacks could not find their `VaultFs`.

**Fix**

Drive selection now happens before publishing `ACTIVE_API`. Context insertion treats a poisoned mutex as a mount failure and explicitly deletes the just-created filesystem and clears the global API. Existing startup failure paths also remove the context and API.

## [ARCHITECTURE]

### A-01 — cryptographic nonce, AAD, and HKDF design remains sound

`src/crypto.rs` derives separate header, body, and footer keys from a random per-file salt. XChaCha20-Poly1305 uses a random 16-byte nonce prefix plus a block index. AES-256-GCM uses a random 4-byte prefix plus the block index. Kuznyechik-MGM uses an 8-byte prefix plus the block index and enforces the MGM first-bit restriction on the header and body nonce slots. The authenticated prefix includes the suite identifier, salt, nonce slots, and encrypted header length. Block AAD includes the complete prefix, encrypted header, and record header. Footer AAD includes the prefix, encrypted header, domain label, and footer length. The authenticated footer and plaintext hash bind the complete block sequence and original metadata.

No remediation was required for nonce reuse or cross-file splicing. The writer continues to use fresh salts and nonces on replacement files, and the reader rejects malformed ordering and lengths.

### A-02 — egui still has unavoidable current-frame and accessibility copies

Clearing `TextEditState` removes persistent undo history. egui can still materialize a current-frame `String`, IME/preedit buffers, accessibility requests, renderer text, or clipboard data. Eliminating every copy would require a custom text widget that never calls egui's `feed_state` path, plus an application-specific accessibility and IME strategy. The report therefore treats persistent undo retention as fixed and records this dependency-level residual as an explicit memory-model limitation.

### A-03 — secure deletion is best effort by filesystem design

The implementation now protects against path races and overwrites the live handle before unlinking. It cannot guarantee physical destruction on SSD wear leveling, copy-on-write storage, NTFS journals, Volume Shadow Copies, backups, cloud synchronization, or an already-created hibernation image. The UI and README continue to state this limitation.

### A-04 — shutdown is fail-closed at the Windows query boundary

The hidden notification window denies suspend and session-end queries until the lock tick completes. This avoids returning success while sensitive state is still mounted. A forced power loss, a termination that skips the query, or a crash remains outside application control. The lock path is still idempotent and wipes key, mount, cache, editor, note, recovery, and job state when it runs.

### A-05 — environment-dependent integration tests

WinFsp integration tests require a functional driver and permissions to create a filesystem. The import hard-link regression requires a filesystem that permits hard links in the temporary test directory. Those capabilities are available in the current runner and the final full suite passes. The tests retain their explicit capability checks so a future runner reports a clear failure if those capabilities disappear.
