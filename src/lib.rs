//! CryptoSneaker — portable encrypted vault with screen-capture protection for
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
//! * [`mount`] — Work Session virtual drive: loopback WebDAV server, Windows
//!   network drive connection, encrypted folder index, RAM caches, debounced
//!   writes, forced unmount order and WinFsp detection.
//! * `win_security` (Windows only) — capture protection, threat monitoring,
//!   DPAPI memory encryption, `VirtualLock`, process mitigations and idle
//!   detection.
//!
//! On Windows, `app` and `ui` provide the `eframe` desktop application and the
//! `CryptoSneaker` binary entry point.

#[cfg(windows)]
pub mod app;
pub mod auth;
pub mod crypto;
pub mod integrity;
pub mod mount;
#[cfg(windows)]
pub mod ui;
pub mod vault_format;

#[cfg(windows)]
pub mod win_security;
