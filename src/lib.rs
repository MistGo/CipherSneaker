//! CipherSneaker — portable encrypted vault with screen-capture protection for
//! Windows 10/11.
//!
//! # Modules
//!
//! * [`crypto`] — Argon2id, HKDF-SHA256, XChaCha20-Poly1305, AES-256-GCM,
//!   Kuznyechik-MGM and zeroizing key types.
//! * [`vault_format`] — block-based authenticated `.vault` container, random
//!   range reads, header-only metadata reads and best-effort secure deletion.
//! * [`auth`] — vault settings with wrapped envelope keys, key file support,
//!   optional TOTP two-factor authentication, recovery codes and persistent
//!   failed-attempt throttling.
//! * [`integrity`] — executable self-hash trailer verification.
//! * [`mount`] — Work Session Mount Drive: block-backed virtual filesystem,
//!   debounced writes, vault directory lock and native WinFsp adapter.
//! * [`storage`] — transactions, encrypted backups, vault health checks and
//!   verified source tracking.
//! * `win_security` (Windows only) — capture protection, threat monitoring,
//!   DPAPI memory encryption, `VirtualLock`, process mitigations, idle
//!   detection and power/session lock notifications.
//!
//! On Windows, `app` and `ui` provide the `eframe` desktop application and the
//! `CipherSneaker` binary entry point.

#[cfg(windows)]
pub mod app;
pub mod auth;
pub mod crypto;
pub mod integrity;
pub mod mount;
pub mod protected;
pub mod storage;
#[cfg(windows)]
pub mod ui;
pub mod vault_format;
mod versions;

pub use storage::health as doctor;

#[cfg(windows)]
pub mod win_security;
