//! NullView — portable encrypted vault with screen-capture protection for
//! Windows 10/11.
//!
//! # Implemented modules
//!
//! * [`crypto`] — Argon2id, HKDF-SHA256, XChaCha20-Poly1305 and zeroizing key
//!   types.
//! * [`vault_format`] — the authenticated `.vault` container, streaming
//!   encryption/decryption, header-only metadata reads and best-effort secure
//!   deletion.
//!
//! Implemented modules:
//!
//! * [`auth`] — vault settings with wrapped envelope keys, key file support,
//!   TOTP two-factor authentication, recovery codes and mouse-entropy mixing.
//! * [`crypto`] — Argon2id, HKDF-SHA256, XChaCha20-Poly1305 and zeroizing key
//!   types.
//! * [`vault_format`] — the authenticated `.vault` container, streaming
//!   encryption/decryption, header-only metadata reads and best-effort secure
//!   deletion.
//! * `win_security` (Windows only) — capture protection, threat monitoring,
//!   DPAPI memory encryption, `VirtualLock`, process mitigations and idle
//!   detection.
//!
//! The hybrid WinFsp/WebDAV work-session mount (`mount`), application state
//! and the `eframe` UI are implemented in stage 4 on top of this library.

pub mod auth;
pub mod crypto;
pub mod vault_format;

#[cfg(windows)]
pub mod win_security;
