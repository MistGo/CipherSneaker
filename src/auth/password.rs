use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
    AuthError, BASE32_ALPHABET, INFO_PASSWORD_KEK, INFO_RECOVERY_KEK, KEYFILE_LEN,
    MIN_PASSWORD_LEN, RECOVERY_CODE_BYTES, RECOVERY_CODE_CHARS,
};
use crate::crypto::{
    derive_password_key, derive_subkey, fill_random, open, seal, CryptoError, KdfParams, MasterKey,
    SecretKey, AEAD_NONCE_LEN, AEAD_TAG_LEN, KEY_LEN, SALT_LEN,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SealedBox {
    nonce: String,
    ciphertext: String,
}

/// A 64-byte key file (`master.key`) that can be stored on a separate USB
/// drive. Its memory is wiped on drop and its `Debug` output is redacted.
pub struct Keyfile(Zeroizing<[u8; KEYFILE_LEN]>);

impl Keyfile {
    /// Generates a fresh random key file from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Crypto`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = Zeroizing::new([0u8; KEYFILE_LEN]);
        fill_random(&mut bytes[..])?;
        Ok(Self(bytes))
    }

    /// Wraps caller-provided bytes. The caller remains responsible for
    /// wiping the source array.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEYFILE_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Reads a key file from disk. The file must be a regular file of exactly
    /// [`KEYFILE_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidKeyfile`] for non-regular files or files of
    /// the wrong size, and [`AuthError::Io`] for read failures.
    pub fn read_from_file(path: &Path) -> Result<Self, AuthError> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(AuthError::InvalidKeyfile("key file is not a regular file"));
        }
        if metadata.len() != KEYFILE_LEN as u64 {
            return Err(AuthError::InvalidKeyfile(
                "key file must be exactly 64 bytes",
            ));
        }

        let mut file = File::open(path)?;
        let mut bytes = Zeroizing::new([0u8; KEYFILE_LEN]);
        file.read_exact(&mut bytes[..]).map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                AuthError::InvalidKeyfile("key file changed while reading")
            } else {
                AuthError::Io(error)
            }
        })?;
        Ok(Self(bytes))
    }

    /// Writes the key to a new file. Existing files are never overwritten.
    ///
    /// On a write error, a partially created file is removed on a best-effort
    /// basis.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Io`] if the file already exists or cannot be
    /// written.
    pub fn write_new_file(&self, path: &Path) -> Result<(), AuthError> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;

        let write_result = (|| -> io::Result<()> {
            file.write_all(&self.0[..])?;
            file.flush()?;
            file.sync_all()
        })();
        drop(file);

        if let Err(error) = write_result {
            let _ = fs::remove_file(path);
            return Err(AuthError::Io(error));
        }
        Ok(())
    }

    /// Exposes the raw 64 key-file bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEYFILE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Keyfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Keyfile([REDACTED])")
    }
}

/// A 24-character Base32 recovery code (120 bits of entropy).
///
/// The canonical form has no separators. [`RecoveryCode::grouped`] returns a
/// readable copy grouped in blocks of four for display.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    /// Generates a fresh recovery code from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Crypto`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, AuthError> {
        let mut bytes = Zeroizing::new([0u8; RECOVERY_CODE_BYTES]);
        fill_random(&mut bytes[..])?;
        Ok(Self(Zeroizing::new(encode_base32(&bytes[..]))))
    }

    /// Parses user input, ignoring case, spaces, tabs and hyphens.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidRecoveryCode`] when the normalized input is
    /// not 24 characters from the RFC 4648 Base32 alphabet (`A-Z`, `2-7`).
    pub fn parse(input: &str) -> Result<Self, AuthError> {
        let normalized: String = input
            .chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '-')
            .map(|character| character.to_ascii_uppercase())
            .collect();

        if normalized.len() != RECOVERY_CODE_CHARS
            || !normalized
                .bytes()
                .all(|byte| BASE32_ALPHABET.contains(&byte))
        {
            return Err(AuthError::InvalidRecoveryCode);
        }

        Ok(Self(Zeroizing::new(normalized)))
    }

    /// Canonical 24-character form without separators.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Human-friendly form grouped in blocks of four: `XXXX-XXXX-...`.
    #[must_use]
    pub fn grouped(&self) -> String {
        let mut grouped = String::with_capacity(RECOVERY_CODE_CHARS + 5);
        for (index, character) in self.0.chars().enumerate() {
            if index > 0 && index % 4 == 0 {
                grouped.push('-');
            }
            grouped.push(character);
        }
        grouped
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode([REDACTED])")
    }
}

fn encode_base32(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(RECOVERY_CODE_CHARS);
    let mut accumulator = 0u128;
    let mut available_bits = 0u32;

    for &byte in bytes {
        accumulator = (accumulator << 8) | u128::from(byte);
        available_bits += 8;
        while available_bits >= 5 {
            available_bits -= 5;
            let index = ((accumulator >> available_bits) & 0x1f) as usize;
            output.push(char::from(BASE32_ALPHABET[index]));
        }
        accumulator &= (1u128 << available_bits) - 1;
    }

    if available_bits > 0 {
        let index = ((accumulator << (5 - available_bits)) & 0x1f) as usize;
        output.push(char::from(BASE32_ALPHABET[index]));
    }
    output
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

pub(super) fn decode_hex(input: &str) -> Result<Vec<u8>, AuthError> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(AuthError::CorruptConfig("odd-length hex field"));
    }

    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = nibble(pair[0]).ok_or(AuthError::CorruptConfig("invalid hex field"))?;
        let low = nibble(pair[1]).ok_or(AuthError::CorruptConfig("invalid hex field"))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

pub(super) fn decode_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], AuthError> {
    let bytes = decode_hex(input)?;
    if bytes.len() != N {
        return Err(AuthError::CorruptConfig(
            "hex field has an unexpected length",
        ));
    }
    let mut output = [0u8; N];
    output.copy_from_slice(&bytes);
    Ok(output)
}

pub(super) fn random_array<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut output = [0u8; N];
    fill_random(&mut output)?;
    Ok(output)
}

pub(super) fn validate_sealed(
    sealed: &SealedBox,
    plaintext_len: usize,
    error: &'static str,
) -> Result<(), AuthError> {
    decode_hex_exact::<AEAD_NONCE_LEN>(&sealed.nonce)
        .map_err(|_| AuthError::CorruptConfig(error))?;
    let ciphertext = decode_hex(&sealed.ciphertext).map_err(|_| AuthError::CorruptConfig(error))?;
    if ciphertext.len() != plaintext_len + AEAD_TAG_LEN {
        return Err(AuthError::CorruptConfig(error));
    }
    Ok(())
}

pub(super) fn new_sealed(
    key: &SecretKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBox, AuthError> {
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let ciphertext = seal(key, &nonce, plaintext, aad)?;
    Ok(SealedBox {
        nonce: encode_hex(&nonce),
        ciphertext: encode_hex(&ciphertext),
    })
}

pub(super) fn open_sealed(
    sealed: &SealedBox,
    key: &SecretKey,
    aad: &[u8],
) -> Result<crate::protected::ProtectedBuffer, AuthError> {
    let nonce = decode_hex_exact::<AEAD_NONCE_LEN>(&sealed.nonce)
        .map_err(|_| AuthError::CorruptConfig("invalid sealed nonce"))?;
    let ciphertext = decode_hex(&sealed.ciphertext)
        .map_err(|_| AuthError::CorruptConfig("invalid sealed ciphertext"))?;
    open(key, &nonce, &ciphertext, aad).map_err(|error| match error {
        CryptoError::AuthenticationFailed => AuthError::AuthenticationFailed,
        other => AuthError::Crypto(other),
    })
}

pub(super) fn seal_master_key(
    wrapping_key: &SecretKey,
    master_key: &MasterKey,
    aad: &[u8],
) -> Result<SealedBox, AuthError> {
    new_sealed(wrapping_key, &master_key.expose_secret()[..], aad)
}

pub(super) fn unwrap_master_key(
    sealed: &SealedBox,
    wrapping_key: &SecretKey,
    aad: &[u8],
) -> Result<MasterKey, AuthError> {
    let plaintext = open_sealed(sealed, wrapping_key, aad)?;
    if plaintext.len() != KEY_LEN {
        return Err(AuthError::CorruptConfig(
            "wrapped master key has an invalid length",
        ));
    }
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&plaintext);
    Ok(MasterKey::from_secret(SecretKey::from_zeroizing(bytes)))
}

pub(super) fn derive_password_kek(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
    keyfile: Option<&Keyfile>,
) -> Result<SecretKey, AuthError> {
    let password_key = derive_password_key(password, salt, params)?;
    let keyfile_salt = keyfile.map(|file| &file.expose_secret()[..]);
    let kek = derive_subkey(&password_key, keyfile_salt, INFO_PASSWORD_KEK)?;
    Ok(kek)
}

pub(super) fn derive_recovery_kek(
    code: &str,
    salt: &[u8; SALT_LEN],
) -> Result<SecretKey, AuthError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_slice()), code.as_bytes());
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(INFO_RECOVERY_KEK, &mut output[..])
        .map_err(|_| AuthError::Crypto(CryptoError::HkdfExpandFailed))?;
    Ok(SecretKey::from_zeroizing(output))
}

pub(super) fn validate_new_password(password: &[u8]) -> Result<(), AuthError> {
    let length =
        std::str::from_utf8(password).map_or_else(|_| password.len(), |text| text.chars().count());
    if length < MIN_PASSWORD_LEN {
        return Err(AuthError::WeakPassword);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_encoding_matches_rfc_4648_bit_patterns() {
        assert_eq!(encode_base32(&[0u8; 15]), "A".repeat(24));
        assert_eq!(encode_base32(&[0xffu8; 15]), "7".repeat(24));

        // 0x00 0x01 -> 00000 00000 00001 00 -> "AAAQ" (unpadded)
        assert_eq!(encode_base32(&[0x00, 0x01]), "AAAQ");
        // 0x01 0x00 -> 00000 00100 00000 00 -> "AEAA" (unpadded)
        assert_eq!(encode_base32(&[0x01, 0x00]), "AEAA");
    }

    #[test]
    fn recovery_code_parses_grouped_lowercase_input() {
        let code = RecoveryCode::generate().unwrap();
        assert_eq!(code.as_str().len(), RECOVERY_CODE_CHARS);
        assert_eq!(code.grouped().len(), RECOVERY_CODE_CHARS + 5);

        let typed = format!("  {}  ", code.grouped().to_ascii_lowercase());
        let parsed = RecoveryCode::parse(&typed).unwrap();
        assert_eq!(parsed.as_str(), code.as_str());
        assert_eq!(format!("{code:?}"), "RecoveryCode([REDACTED])");

        for invalid in [
            "",
            "short",
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAA0",
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
        ] {
            assert!(matches!(
                RecoveryCode::parse(invalid),
                Err(AuthError::InvalidRecoveryCode)
            ));
        }
    }

    #[test]
    fn hex_helpers_roundtrip_and_reject_invalid_input() {
        let bytes = [0x00u8, 0x0f, 0x10, 0xff, 0xa5];
        let encoded = encode_hex(&bytes);
        assert_eq!(encoded, "000f10ffa5");
        assert_eq!(decode_hex(&encoded).unwrap(), bytes);
        assert!(matches!(decode_hex("0"), Err(AuthError::CorruptConfig(_))));
        assert!(matches!(decode_hex("zz"), Err(AuthError::CorruptConfig(_))));
        assert!(matches!(
            decode_hex_exact::<4>(&encoded),
            Err(AuthError::CorruptConfig(_))
        ));
    }
}
