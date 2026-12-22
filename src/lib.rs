//! CryptoSneaker — portable encrypted vault with screen-capture protection for
//! Windows 10/11.
//!
//! # Modules
//!
//! * [`crypto`] — Argon2id, HKDF-SHA256, XChaCha20-Poly1305 and zeroizing key
//!   types.
//! * [`vault_format`] — block-based authenticated `.vault` container, random
//!   range reads, header-only metadata reads and best-effort secure deletion.
//! * [`auth`] — vault settings with wrapped envelope keys, key file support,
//!   optional TOTP two-factor authentication, recovery codes and persistent
//!   failed-attempt throttling.
//! * [`integrity`] — executable self-hash trailer verification.
//! * `win_security` (Windows only) — capture protection, threat monitoring,
//!   DPAPI memory encryption, `VirtualLock`, process mitigations and idle
//!   detection.
//!
//! On Windows, `app` and `ui` provide the `eframe` desktop application and the
//! `CryptoSneaker` binary entry point. Mount Drive is intentionally absent
//! from the MVP and will be rebuilt on top of the block format later.

#[cfg(windows)]
pub mod app;
pub mod auth;
pub mod crypto;
pub mod integrity;
#[cfg(windows)]
pub mod ui;
pub mod vault_format;

#[cfg(windows)]
pub mod win_security;
