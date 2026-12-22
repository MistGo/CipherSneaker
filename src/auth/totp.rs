use std::fmt;

use qrcode::{Color, QrCode};
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use super::password::{new_sealed, SealedBox};
use super::{
    AuthError, AAD_TOTP_SECRET, INFO_TOTP_KEY, QR_QUIET_ZONE_MODULES, TOTP_ACCOUNT,
    TOTP_CODE_DIGITS, TOTP_ISSUER, TOTP_SECRET_LEN, TOTP_SKEW_STEPS, TOTP_STEP_SECONDS,
};
use crate::crypto::{fill_random, MasterKey};

pub(super) fn build_totp(secret: &[u8]) -> Result<Totp, AuthError> {
    if secret.len() != TOTP_SECRET_LEN {
        return Err(AuthError::CorruptConfig("invalid TOTP secret length"));
    }
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_CODE_DIGITS as u8)
        .with_skew(TOTP_SKEW_STEPS)
        .with_step_duration(TOTP_STEP_SECONDS)
        .with_secret(secret.to_vec())
        .with_account_name(TOTP_ACCOUNT)
        .with_issuer(Some(TOTP_ISSUER))
        .build()
        .map_err(|_| AuthError::TotpSetupFailed)
}

pub(super) fn normalize_totp_code(code: &str) -> Option<String> {
    let cleaned: String = code
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '-')
        .collect();
    if cleaned.len() == TOTP_CODE_DIGITS && cleaned.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// Square QR code matrix (dark modules = `1`), including a four-module quiet
/// zone. The buffers are zeroized on drop and the module data is not printed
/// by `Debug`.
pub struct QrMatrix {
    width: usize,
    modules: Zeroizing<Vec<u8>>,
}

impl QrMatrix {
    /// Number of modules along one side, including the quiet zone.
    #[must_use]
    pub fn width(&self) -> usize {
        self.width
    }

    /// Returns `true` if the module at `(x, y)` is dark. Out-of-range
    /// coordinates return `false`.
    #[must_use]
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        if x >= self.width || y >= self.width {
            return false;
        }
        self.modules
            .get(y * self.width + x)
            .is_some_and(|module| *module != 0)
    }

    /// Row-major module data (`1` = dark, `0` = light), length
    /// `width * width`.
    #[must_use]
    pub fn modules(&self) -> &[u8] {
        &self.modules
    }
}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QrMatrix")
            .field("width", &self.width)
            .finish_non_exhaustive()
    }
}

fn build_qr_matrix(data: &str) -> Result<QrMatrix, AuthError> {
    let code = QrCode::new(data.as_bytes()).map_err(|_| AuthError::QrEncodingFailed)?;
    let code_width = code.width();
    let width = code_width + QR_QUIET_ZONE_MODULES * 2;
    let mut modules = Zeroizing::new(vec![0u8; width * width]);

    for y in 0..code_width {
        for x in 0..code_width {
            if code[(x, y)] == Color::Dark {
                modules[(y + QR_QUIET_ZONE_MODULES) * width + (x + QR_QUIET_ZONE_MODULES)] = 1;
            }
        }
    }

    Ok(QrMatrix { width, modules })
}

/// Secrets shown once during TOTP enrollment: the Base32 secret, the
/// `otpauth://` URI and its QR matrix. Strings are wiped on drop.
pub struct TotpProvisioning {
    secret_base32: Zeroizing<String>,
    otpauth_uri: Zeroizing<String>,
    qr: QrMatrix,
}

impl TotpProvisioning {
    /// Base32-encoded shared secret for manual entry.
    #[must_use]
    pub fn secret_base32(&self) -> &str {
        &self.secret_base32
    }

    /// `otpauth://totp/...` provisioning URI.
    #[must_use]
    pub fn otpauth_uri(&self) -> &str {
        &self.otpauth_uri
    }

    /// QR code matrix encoding [`TotpProvisioning::otpauth_uri`].
    #[must_use]
    pub fn qr(&self) -> &QrMatrix {
        &self.qr
    }
}

impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpProvisioning")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("qr_width", &self.qr.width())
            .finish()
    }
}

fn build_provisioning(totp: &Totp) -> Result<TotpProvisioning, AuthError> {
    let uri = totp.to_url().map_err(|_| AuthError::TotpSetupFailed)?;
    let secret_base32 = totp.secret().to_base32();
    let qr = build_qr_matrix(&uri)?;
    Ok(TotpProvisioning {
        secret_base32: Zeroizing::new(secret_base32),
        otpauth_uri: Zeroizing::new(uri),
        qr,
    })
}

pub(super) fn generate_totp_material(
    master_key: &MasterKey,
) -> Result<(Totp, SealedBox, TotpProvisioning), AuthError> {
    let mut secret = Zeroizing::new([0u8; TOTP_SECRET_LEN]);
    fill_random(&mut secret[..])?;

    let totp = build_totp(&secret[..])?;
    let provisioning = build_provisioning(&totp)?;
    let totp_key = master_key.derive_subkey(None, INFO_TOTP_KEY)?;
    let sealed = new_sealed(&totp_key, &secret[..], AAD_TOTP_SECRET)?;
    Ok((totp, sealed, provisioning))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_code_normalization_accepts_spaces_and_hyphens() {
        assert_eq!(normalize_totp_code("123456").as_deref(), Some("123456"));
        assert_eq!(normalize_totp_code(" 123-456 ").as_deref(), Some("123456"));
        assert_eq!(normalize_totp_code("12345"), None);
        assert_eq!(normalize_totp_code("12345a"), None);
        assert_eq!(normalize_totp_code("1234567"), None);
    }
}
