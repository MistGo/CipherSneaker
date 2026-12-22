//! Self-integrity check for the `CipherSneaker.exe` binary.
//!
//! After a release build, `scripts/seal_exe.py` appends a 40-byte trailer to
//! the executable:
//!
//! ```text
//! [ magic "CSH25601" (8 bytes) ][ SHA-256 of the preceding file (32 bytes) ]
//! ```
//!
//! At startup the application reads its own executable, verifies the trailer
//! and recomputes SHA-256 over everything before the trailer. Windows ignores
//! the overlay when loading a PE file, so the sealed executable stays runnable.
//!
//! # Limitations
//!
//! A plain hash is not a cryptographic signature. It detects accidental
//! corruption and casual hex edits, and the UI warns when the binary was
//! modified. An attacker who patches the executable can recompute and append
//! a new trailer. Strong authenticity requires Authenticode code signing or
//! a signature made with a private key that never ships with the binary.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

/// Magic bytes of the integrity trailer.
pub const TRAILER_MAGIC: [u8; 8] = *b"CSH25601";

/// Length of the SHA-256 digest in the trailer.
pub const DIGEST_LEN: usize = 32;

/// Total trailer length in bytes.
pub const TRAILER_LEN: usize = TRAILER_MAGIC.len() + DIGEST_LEN;

/// Result of verifying an executable against its integrity trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityStatus {
    /// Trailer is present and matches the SHA-256 of the rest of the file.
    Verified {
        /// SHA-256 digest of the protected prefix.
        digest: [u8; DIGEST_LEN],
        /// Size of the protected prefix in bytes.
        protected_len: u64,
    },
    /// No integrity trailer was found (for example, an unsealed build).
    Unsealed,
    /// Trailer is present but the hash does not match: the file changed.
    Mismatch {
        /// Digest stored in the trailer.
        expected: [u8; DIGEST_LEN],
        /// Digest computed from the file.
        actual: [u8; DIGEST_LEN],
    },
    /// The executable could not be read.
    Io(String),
}

impl IntegrityStatus {
    /// Returns `true` only for [`IntegrityStatus::Verified`].
    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    /// Returns `true` for a hash mismatch (tampering or corruption).
    #[must_use]
    pub fn is_tampered(&self) -> bool {
        matches!(self, Self::Mismatch { .. })
    }

    /// Short uppercase hex prefix of the verified digest, if verified.
    #[must_use]
    pub fn short_digest(&self) -> Option<String> {
        match self {
            Self::Verified { digest, .. } => Some(hex(&digest[..8])),
            _ => None,
        }
    }
}

impl fmt::Display for IntegrityStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified {
                digest,
                protected_len,
            } => write!(
                formatter,
                "verified (SHA-256 {}, {protected_len} bytes protected)",
                hex(&digest[..8])
            ),
            Self::Unsealed => formatter.write_str("not sealed (no integrity trailer)"),
            Self::Mismatch { expected, actual } => write!(
                formatter,
                "MISMATCH: expected {}, calculated {}",
                hex(&expected[..8]),
                hex(&actual[..8])
            ),
            Self::Io(error) => write!(formatter, "could not read executable: {error}"),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn sha256_prefix(path: &Path, prefix_len: u64) -> io::Result<[u8; DIGEST_LEN]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut remaining = prefix_len;
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = file.read(&mut buffer[..take])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "executable ended before the trailer",
            ));
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }
    Ok(hasher.finalize().into())
}

/// Verifies the executable at `path` against its appended integrity trailer.
#[must_use]
pub fn verify_executable(path: &Path) -> IntegrityStatus {
    match verify_executable_inner(path) {
        Ok(status) => status,
        Err(error) => IntegrityStatus::Io(error.to_string()),
    }
}

fn verify_executable_inner(path: &Path) -> io::Result<IntegrityStatus> {
    let length = fs::metadata(path)?.len();
    if length < TRAILER_LEN as u64 {
        return Ok(IntegrityStatus::Unsealed);
    }

    let protected_len = length - TRAILER_LEN as u64;
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(protected_len))?;
    let mut trailer = [0u8; TRAILER_LEN];
    file.read_exact(&mut trailer)?;
    drop(file);

    if trailer[..TRAILER_MAGIC.len()] != TRAILER_MAGIC {
        return Ok(IntegrityStatus::Unsealed);
    }

    let mut expected = [0u8; DIGEST_LEN];
    expected.copy_from_slice(&trailer[TRAILER_MAGIC.len()..]);
    let actual = sha256_prefix(path, protected_len)?;
    if expected == actual {
        Ok(IntegrityStatus::Verified {
            digest: actual,
            protected_len,
        })
    } else {
        Ok(IntegrityStatus::Mismatch { expected, actual })
    }
}

/// Verifies the currently running executable.
#[must_use]
pub fn verify_own_executable() -> IntegrityStatus {
    match std::env::current_exe() {
        Ok(path) => verify_executable(&path),
        Err(error) => IntegrityStatus::Io(error.to_string()),
    }
}

/// Appends an integrity trailer to an unsealed executable and returns the
/// SHA-256 digest that was written.
///
/// The file must be a normal PE executable without an existing trailer.
pub fn seal_executable(path: &Path) -> io::Result<[u8; DIGEST_LEN]> {
    let length = fs::metadata(path)?.len();
    if length < TRAILER_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file is too small to be a PE executable",
        ));
    }
    if matches!(
        verify_executable_inner(path)?,
        IntegrityStatus::Verified { .. }
    ) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "executable is already sealed",
        ));
    }

    // If an old, invalid trailer is present (for example, from a previous
    // seal), strip it before computing the new digest.
    let has_trailer_magic = {
        let mut file = File::open(path)?;
        let mut magic = [0u8; 8];
        file.seek(SeekFrom::Start(length - TRAILER_LEN as u64))?;
        file.read_exact(&mut magic)?;
        magic == TRAILER_MAGIC
    };
    if has_trailer_magic {
        let file = fs::OpenOptions::new().write(true).open(path)?;
        file.set_len(length - TRAILER_LEN as u64)?;
    }

    let protected_len = fs::metadata(path)?.len();
    let digest = sha256_prefix(path, protected_len)?;
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    file.write_all(&TRAILER_MAGIC)?;
    file.write_all(&digest)?;
    file.flush()?;
    file.sync_all()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_file(payload: &[u8]) -> std::path::PathBuf {
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ciphersneaker-integrity-{}-{id}.bin",
            std::process::id()
        ));
        fs::write(&path, payload).unwrap();
        path
    }

    #[test]
    fn unsealed_file_has_no_trailer() {
        let path = temp_file(b"not sealed yet");
        assert_eq!(verify_executable(&path), IntegrityStatus::Unsealed);
        let _ = fs::remove_file(path);
    }

    fn payload() -> Vec<u8> {
        (0..96u8)
            .map(|value| value.wrapping_mul(7).wrapping_add(3))
            .collect()
    }

    #[test]
    fn sealed_file_verifies_and_detects_tampering() {
        let original = payload();
        let path = temp_file(&original);
        let digest = seal_executable(&path).unwrap();
        let status = verify_executable(&path);
        assert!(status.is_verified());
        match status {
            IntegrityStatus::Verified {
                digest: verified,
                protected_len,
            } => {
                assert_eq!(verified, digest);
                assert_eq!(protected_len, original.len() as u64);
            }
            other => panic!("unexpected status: {other:?}"),
        }

        // Sealing twice is rejected.
        assert!(seal_executable(&path).is_err());

        // Modify one byte of the protected prefix: verification must fail.
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let tampered = verify_executable(&path);
        assert!(tampered.is_tampered(), "tampered status: {tampered:?}");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn resealing_strips_an_old_trailer() {
        let path = temp_file(&payload());
        seal_executable(&path).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[2] ^= 0x40;
        fs::write(&path, &bytes).unwrap();
        assert!(verify_executable(&path).is_tampered());
        seal_executable(&path).unwrap();
        assert!(verify_executable(&path).is_verified());
        let _ = fs::remove_file(path);
    }
}
