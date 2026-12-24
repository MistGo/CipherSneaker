//! Text-viewer character encodings and page-boundary-safe decoding.
//!
//! The vault stores original bytes. Legacy encodings are decoded only for
//! display; editing remains UTF-8-only.

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::{
    Encoding, IBM866, KOI8_R, KOI8_U, UTF_16BE, UTF_16LE, UTF_8, WINDOWS_1251, WINDOWS_1252,
};
use zeroize::Zeroizing;

/// Character encoding offered by the read-only text viewer.
///
/// `Auto` is a selection value only; opening or changing to it resolves to a
/// concrete encoding stored alongside the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    /// Detect from a leading sample. Ambiguous legacy text can still be
    /// overridden manually.
    Auto,
    /// UTF-8 (also covers plain ASCII).
    Utf8,
    /// Windows-1251, the common legacy Russian Windows encoding.
    Windows1251,
    /// KOI8-R legacy Russian Unix/network encoding.
    Koi8R,
    /// KOI8-U, the Ukrainian variant of KOI8.
    Koi8U,
    /// CP866 / IBM866 legacy DOS console encoding.
    Cp866,
    /// Windows-1252 legacy Western European encoding.
    Windows1252,
    /// UTF-16 little-endian.
    Utf16Le,
    /// UTF-16 big-endian.
    Utf16Be,
}

impl TextEncoding {
    /// Choices shown in the viewer, with the most useful Russian encodings
    /// immediately after UTF-8.
    pub(crate) const ALL: [Self; 9] = [
        Self::Auto,
        Self::Utf8,
        Self::Windows1251,
        Self::Cp866,
        Self::Koi8R,
        Self::Koi8U,
        Self::Windows1252,
        Self::Utf16Le,
        Self::Utf16Be,
    ];

    /// Human-readable menu label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto-detect",
            Self::Utf8 => "UTF-8 / ASCII",
            Self::Windows1251 => "Windows-1251",
            Self::Koi8R => "KOI8-R",
            Self::Koi8U => "KOI8-U",
            Self::Cp866 => "CP866 (IBM866)",
            Self::Windows1252 => "Windows-1252",
            Self::Utf16Le => "UTF-16 LE",
            Self::Utf16Be => "UTF-16 BE",
        }
    }

    fn decoder(self) -> Option<&'static Encoding> {
        match self {
            Self::Auto => None,
            Self::Utf8 => Some(UTF_8),
            Self::Windows1251 => Some(WINDOWS_1251),
            Self::Koi8R => Some(KOI8_R),
            Self::Koi8U => Some(KOI8_U),
            Self::Cp866 => Some(IBM866),
            Self::Windows1252 => Some(WINDOWS_1252),
            Self::Utf16Le => Some(UTF_16LE),
            Self::Utf16Be => Some(UTF_16BE),
        }
    }
}

/// Picks a concrete encoding from a leading plaintext sample.
///
/// UTF-8 is used whenever the sample is valid permitted UTF-8. UTF-16 is
/// auto-detected by its byte-order mark; BOM-less UTF-16 can be selected
/// manually. Legacy single-byte guesses are considered only for metadata that
/// already declares text, because arbitrary binary data can decode as some
/// legacy table without becoming text.
pub(crate) fn detect_encoding(sample: &[u8], total_size: u64, allow_legacy: bool) -> TextEncoding {
    if sample.starts_with(&[0xff, 0xfe]) && !sample.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        return TextEncoding::Utf16Le;
    }
    if sample.starts_with(&[0xfe, 0xff]) {
        return TextEncoding::Utf16Be;
    }
    if super::looks_like_text_prefix(sample) {
        return TextEncoding::Utf8;
    }
    if !allow_legacy || sample.is_empty() {
        return TextEncoding::Utf8;
    }

    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(
        sample,
        u64::try_from(sample.len()).is_ok_and(|len| len >= total_size),
    );
    let guessed = detector.guess(None, Utf8Detection::Allow);
    let detected = if guessed == WINDOWS_1251 {
        TextEncoding::Windows1251
    } else if guessed == KOI8_U || guessed == KOI8_R {
        TextEncoding::Koi8U
    } else if guessed == IBM866 {
        TextEncoding::Cp866
    } else if guessed == WINDOWS_1252 {
        TextEncoding::Windows1252
    } else if guessed == UTF_8 {
        TextEncoding::Utf8
    } else {
        // The detector supports many web encodings outside this viewer's menu.
        // For an unsupported guess, windows-1252 is the least surprising
        // display fallback and the encoding menu can always override it.
        TextEncoding::Windows1252
    };
    let Some(decoder) = detected.decoder() else {
        return TextEncoding::Windows1252;
    };
    let (decoded, _) = decoder.decode_without_bom_handling(sample);
    if super::looks_like_text_prefix(decoded.as_bytes()) {
        detected
    } else {
        TextEncoding::Windows1252
    }
}

fn high_surrogate(unit: u16) -> bool {
    (0xd800..=0xdbff).contains(&unit)
}

/// Decodes one raw byte page into display text while keeping page boundaries
/// on character boundaries. Returns the decoded text and how many raw bytes
/// it consumed.
///
/// `bytes` may include a few look-ahead bytes beyond the nominal page size so
/// a split UTF-8 sequence or UTF-16 surrogate pair can be completed. `offset`
/// is the absolute plaintext offset of `bytes[0]`; `total_size` is the whole
/// file size.
pub(crate) fn decode_text_page(
    bytes: &[u8],
    encoding: TextEncoding,
    offset: u64,
    total_size: u64,
) -> Result<(Zeroizing<String>, u64), String> {
    if encoding == TextEncoding::Auto {
        return Err("Auto-detect must be resolved before decoding a page.".to_owned());
    }
    if bytes.is_empty() {
        return Ok((Zeroizing::new(String::new()), 0));
    }
    if encoding == TextEncoding::Utf8 {
        let bom = usize::from(offset == 0 && bytes.starts_with(&[0xef, 0xbb, 0xbf])) * 3;
        let payload = bytes.get(bom..).unwrap_or_default();
        let mut take = match std::str::from_utf8(payload) {
            Ok(_) => payload.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => payload.len(),
        };
        if take == 0 && !payload.is_empty() {
            take = payload.len();
        }
        let text = String::from_utf8_lossy(payload.get(..take).unwrap_or_default()).into_owned();
        return Ok((Zeroizing::new(text), (bom + take) as u64));
    }
    if encoding == TextEncoding::Utf16Le || encoding == TextEncoding::Utf16Be {
        let order = if encoding == TextEncoding::Utf16Le {
            [0xff, 0xfe]
        } else {
            [0xfe, 0xff]
        };
        let bom = usize::from(offset == 0 && bytes.starts_with(&order)) * 2;
        let payload = bytes.get(bom..).unwrap_or_default();
        let mut take = payload.len() & !1;
        if take >= 2
            && offset
                .saturating_add(bom as u64)
                .saturating_add(take as u64)
                < total_size
        {
            let last_pair = payload
                .get(take.saturating_sub(2)..take)
                .unwrap_or_default();
            let last = if encoding == TextEncoding::Utf16Le {
                u16::from_le_bytes([
                    *last_pair.first().unwrap_or(&0),
                    *last_pair.get(1).unwrap_or(&0),
                ])
            } else {
                u16::from_be_bytes([
                    *last_pair.first().unwrap_or(&0),
                    *last_pair.get(1).unwrap_or(&0),
                ])
            };
            if high_surrogate(last) {
                take = take.saturating_sub(2);
            }
        }
        let Some(decoder) = encoding.decoder() else {
            return Err("UTF-16 decoder unavailable.".to_owned());
        };
        let (decoded, _) =
            decoder.decode_without_bom_handling(payload.get(..take).unwrap_or_default());
        let mut text = decoded.into_owned();
        let mut consumed = bom.saturating_add(take);
        if payload.len() % 2 == 1 && offset.saturating_add(consumed as u64) < total_size {
            text.push('\u{fffd}');
            consumed = consumed.saturating_add(1);
        }
        return Ok((Zeroizing::new(text), consumed as u64));
    }
    let Some(decoder) = encoding.decoder() else {
        return Err("Text decoder unavailable.".to_owned());
    };
    let (decoded, _) = decoder.decode_without_bom_handling(bytes);
    Ok((Zeroizing::new(decoded.into_owned()), bytes.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(text: &str, bom: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        if bom {
            bytes.extend_from_slice(&[0xff, 0xfe]);
        }
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn legacy_encodings_decode_russian_and_respect_page_boundaries() {
        for (encoding, rs) in [
            (TextEncoding::Windows1251, WINDOWS_1251),
            (TextEncoding::Koi8R, KOI8_R),
            (TextEncoding::Koi8U, KOI8_U),
            (TextEncoding::Cp866, IBM866),
        ] {
            let source = "Привет, мир!\r\nВторая строка";
            let (bytes, _, had_errors) = rs.encode(source);
            assert!(
                !had_errors,
                "{encoding:?} must encode the sample losslessly"
            );
            let (page, consumed) =
                decode_text_page(&bytes, encoding, 0, bytes.len() as u64).unwrap();
            assert_eq!(&*page, source, "{encoding:?}");
            assert_eq!(consumed, bytes.len() as u64);
            let decoded_by_utf8 = UTF_8.decode_without_bom_handling(&bytes).0.into_owned();
            assert_ne!(decoded_by_utf8, source);
        }
    }

    #[test]
    fn auto_detects_utf8_utf16_boms_and_legacy_when_text_is_declared() {
        assert_eq!(
            detect_encoding("hello".as_bytes(), 5, false),
            TextEncoding::Utf8
        );
        assert_eq!(
            detect_encoding(&[0xff, 0xfe, b'A', 0], 4, false),
            TextEncoding::Utf16Le
        );
        assert_eq!(
            detect_encoding(&[0xfe, 0xff, 0, b'A'], 4, false),
            TextEncoding::Utf16Be
        );
        assert_eq!(
            detect_encoding(&[0xff, 0xfe, 0, 0], 4, false),
            TextEncoding::Utf8
        );
        assert_eq!(detect_encoding(b"plain", 5, true), TextEncoding::Utf8);

        let long_russian = "Съешь же ещё этих мягких французских булок, да выпей чаю.\n\
                            Широкая электрификация южных губерний даст мощный толчок подъёму сельского хозяйства.\n";
        for (rs, expected) in [
            (WINDOWS_1251, TextEncoding::Windows1251),
            (KOI8_U, TextEncoding::Koi8U),
            (KOI8_R, TextEncoding::Koi8U),
            (IBM866, TextEncoding::Cp866),
        ] {
            let (bytes, _, had_errors) = rs.encode(long_russian);
            assert!(!had_errors);
            assert_eq!(
                detect_encoding(&bytes, bytes.len() as u64, true),
                expected,
                "detector should find a supported Cyrillic encoding for {}",
                rs.name()
            );
            assert_eq!(
                detect_encoding(&bytes, bytes.len() as u64, false),
                TextEncoding::Utf8
            );
        }
        assert_eq!(
            detect_encoding(b"\x00\x01\xff\xfe", 4, false),
            TextEncoding::Utf8
        );
    }

    #[test]
    fn utf16_pages_never_split_a_surrogate_pair_or_drop_a_bom() {
        let source = "A😀B\n";
        let bytes = utf16le(source, true);
        let (first, consumed) = decode_text_page(
            bytes.get(..6).unwrap(),
            TextEncoding::Utf16Le,
            0,
            bytes.len() as u64,
        )
        .unwrap();
        assert_eq!(&*first, "A");
        assert_eq!(consumed, 4);
        let (second, consumed_second) = decode_text_page(
            bytes.get(4..).unwrap(),
            TextEncoding::Utf16Le,
            4,
            bytes.len() as u64,
        )
        .unwrap();
        assert_eq!(&*second, "😀B\n");
        assert_eq!(4 + consumed_second, bytes.len() as u64);

        let odd = utf16le("ok", false)
            .into_iter()
            .chain([0x41])
            .collect::<Vec<_>>();
        let mut decoded = String::new();
        let mut offset = 0u64;
        while offset < odd.len() as u64 {
            let (page, used) = decode_text_page(
                &odd[usize::try_from(offset).unwrap()..],
                TextEncoding::Utf16Le,
                offset,
                odd.len() as u64,
            )
            .unwrap();
            assert!(used > 0);
            decoded.push_str(&page);
            offset += used;
        }
        assert!(decoded.starts_with("ok"));
        assert!(decoded.ends_with('\u{fffd}'));
    }

    #[test]
    fn utf8_page_decode_consumes_a_bom_and_keeps_incomplete_tail_for_next_page() {
        let bytes = b"\xef\xbb\xbfhello \xe2\x82\xac";
        let (first, used) =
            decode_text_page(bytes, TextEncoding::Utf8, 0, bytes.len() as u64).unwrap();
        assert_eq!(&*first, "hello €");
        assert_eq!(used as usize, bytes.len());
        let euro = "€".as_bytes();
        let (prefix, used) = decode_text_page(&euro[..2], TextEncoding::Utf8, 0, 3).unwrap();
        assert_eq!(&*prefix, "\u{fffd}");
        assert_eq!(used, 2);
    }
}
