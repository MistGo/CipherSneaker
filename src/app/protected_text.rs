//! Editable UTF-8 text stored in page-locked, optionally DPAPI-sealed memory.

use std::any::TypeId;
use std::ops::{Deref, Range};

use eframe::egui::text::CharIndex;
use eframe::egui::text_selection::text_cursor_state::byte_index_from_char_index;
use eframe::egui::TextBuffer;
use eframe::epaint::text::ByteRangeExt;
use serde::de::{Error as _, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use crate::protected::ProtectedBuffer;

/// UTF-8 text backed by [`ProtectedBuffer`] instead of an ordinary `String`.
///
/// Edits move bytes inside the pinned allocation and grow it when necessary.
/// The former allocation is zeroized before it is dropped. The type implements
/// `egui::TextBuffer` so the text editor can edit it in place without a
/// pageable second copy.
pub struct ProtectedText {
    buffer: ProtectedBuffer,
}

impl ProtectedText {
    /// Creates an empty protected text buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffer: ProtectedBuffer::zeroed(0),
        }
    }

    /// Copies valid UTF-8 into protected storage.
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        Self {
            buffer: ProtectedBuffer::from_slice(text.as_bytes()),
        }
    }

    /// Reuses an authenticated plaintext buffer after validating its UTF-8.
    ///
    /// # Errors
    ///
    /// Returns the original buffer unchanged if it is not valid UTF-8.
    pub fn from_buffer(buffer: ProtectedBuffer) -> Result<Self, ProtectedBuffer> {
        if std::str::from_utf8(&buffer).is_err() {
            return Err(buffer);
        }
        Ok(Self { buffer })
    }

    /// Borrows the valid UTF-8 text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buffer).expect("ProtectedText always contains valid UTF-8")
    }

    /// Returns whether the backing pages are pinned by `VirtualLock`.
    #[must_use]
    pub fn is_memory_locked(&self) -> bool {
        self.buffer.is_memory_locked()
    }

    /// Returns whether the bytes are currently DPAPI-encrypted in memory.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.buffer.is_sealed()
    }

    /// Empties the text in place and zeroizes its bytes.
    pub fn clear(&mut self) {
        self.buffer.truncate(0);
    }

    /// Retains only characters selected by `keep`, editing in protected memory.
    pub fn retain(&mut self, mut keep: impl FnMut(char) -> bool) {
        let mut keep_at = 0usize;
        let mut remove_ranges = Vec::new();
        for (index, character) in self.as_str().char_indices() {
            if !keep(character) {
                remove_ranges.push((index, index + character.len_utf8()));
            } else {
                keep_at += character.len_utf8();
            }
        }
        let _ = keep_at;
        for (start, end) in remove_ranges.into_iter().rev() {
            self.buffer.remove_range(start, end);
        }
    }

    /// Temporarily encrypts the text in place with Windows DPAPI.
    ///
    /// # Errors
    ///
    /// Returns an error if `CryptProtectMemory` fails.
    #[cfg(windows)]
    pub fn seal(&mut self) -> Result<(), crate::win_security::SecurityError> {
        self.buffer.seal()
    }

    /// Restores DPAPI-protected text for display or editing.
    ///
    /// # Errors
    ///
    /// Returns an error if `CryptUnprotectMemory` fails.
    #[cfg(windows)]
    pub fn unseal(&mut self) -> Result<(), crate::win_security::SecurityError> {
        self.buffer.unseal()
    }
}

impl Default for ProtectedText {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ProtectedText {
    fn clone(&self) -> Self {
        Self::from_text(self.as_str())
    }
}

impl PartialEq for ProtectedText {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for ProtectedText {}

impl Zeroize for ProtectedText {
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl From<String> for ProtectedText {
    fn from(mut text: String) -> Self {
        let protected = Self::from_text(&text);
        text.zeroize();
        protected
    }
}

impl From<&str> for ProtectedText {
    fn from(text: &str) -> Self {
        Self::from_text(text)
    }
}

impl Serialize for ProtectedText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

struct ProtectedTextVisitor;

impl Visitor<'_> for ProtectedTextVisitor {
    type Value = ProtectedText;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("valid UTF-8 text")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if value.is_empty() {
            Ok(ProtectedText::new())
        } else {
            Ok(ProtectedText::from_text(value))
        }
    }
}

impl<'de> Deserialize<'de> for ProtectedText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_str(ProtectedTextVisitor)
            .map_err(D::Error::custom)
    }
}

impl Deref for ProtectedText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl TextBuffer for ProtectedText {
    fn is_mutable(&self) -> bool {
        !self.is_sealed()
    }

    fn as_str(&self) -> &str {
        Self::as_str(self)
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        let byte_index = byte_index_from_char_index(Self::as_str(self), char_index).into();
        if self.buffer.insert(byte_index, text.as_bytes()).is_ok() {
            text.chars().count()
        } else {
            0
        }
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        assert!(
            char_range.start <= char_range.end,
            "start must be <= end, but got {char_range:?}"
        );
        let bytes = byte_index_from_char_index(Self::as_str(self), char_range.start)
            ..byte_index_from_char_index(Self::as_str(self), char_range.end);
        let range = bytes.as_usize();
        self.buffer.remove_range(range.start, range.end);
    }

    fn clear(&mut self) {
        self.buffer.truncate(0);
    }

    fn replace_with(&mut self, text: &str) {
        if let Ok(replacement) = ProtectedBuffer::try_from_slice(text.as_bytes()) {
            self.buffer = replacement;
        }
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_unicode_in_place_without_a_plain_string() {
        let mut text = ProtectedText::from_text("aёж");
        let index = text.as_str().chars().count();
        assert_eq!(text.insert_text("z", CharIndex(index)), 1);
        assert_eq!(text.as_str(), "aёжz");
        let range = CharIndex(1)..CharIndex(3);
        text.delete_char_range(range);
        assert_eq!(text.as_str(), "az");
        text.replace_with("новая строка");
        assert_eq!(text.as_str(), "новая строка");
        text.clear();
        assert_eq!(text.as_str(), "");
        assert!(text.is_memory_locked());
    }

    #[cfg(windows)]
    #[test]
    fn hidden_editor_text_can_be_dpapi_sealed_and_restored_for_editing() {
        let mut text = ProtectedText::from_text("private draft");
        text.seal().unwrap();
        assert!(text.is_sealed());
        assert!(!TextBuffer::is_mutable(&text));
        text.unseal().unwrap();
        assert_eq!(text.as_str(), "private draft");
        assert!(TextBuffer::is_mutable(&text));
    }
}
