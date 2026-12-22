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
//! The Windows security monitor, TOTP/entropy module and `eframe` UI are
//! implemented in the following stages on top of this library.

pub mod crypto;
pub mod vault_format;
