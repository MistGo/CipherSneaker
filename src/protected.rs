//! Growable plaintext storage that is pinned against paging on Windows.
//!
//! The buffer prefers a page-aligned [`crate::win_security::LockedBuffer`]
//! (`VirtualLock`) and falls back to a zeroizing allocation if Windows refuses
//! the lock. It can also be temporarily encrypted in place with DPAPI
//! `CryptProtectMemory`, so content kept while the UI is hidden is not stored
//! as readable bytes even in the pinned working set.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use crate::win_security;

static PINNED_FALLBACK_USED: AtomicBool = AtomicBool::new(false);

/// Errors returned when protected storage cannot grow safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedError {
    /// The requested allocation or length arithmetic could not be completed.
    AllocationFailed,
    /// The buffer is sealed and cannot be changed.
    Sealed,
    /// The requested length overflowed `usize`.
    LengthOverflow,
}

impl fmt::Display for ProtectedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => formatter.write_str("protected memory allocation failed"),
            Self::Sealed => formatter.write_str("protected memory is DPAPI-sealed"),
            Self::LengthOverflow => formatter.write_str("protected memory length overflow"),
        }
    }
}

impl std::error::Error for ProtectedError {}

/// Returns whether any protected buffer in this process had to fall back to
/// ordinary zeroizing memory because Windows refused `VirtualLock`.
#[must_use]
pub fn pinned_memory_fallback_used() -> bool {
    PINNED_FALLBACK_USED.load(Ordering::Relaxed)
}

enum Backing {
    #[cfg(windows)]
    Locked(win_security::LockedBuffer),
    Fallback(Zeroizing<Vec<u8>>),
}

/// Growable plaintext bytes stored in pinned memory when possible.
///
/// The logical [`len`](Self::len) can be shorter than the allocation. Slack
/// bytes are always zero. Dropping the value zeroizes all allocated bytes.
/// `Debug` prints only lengths and protection state, never content.
pub struct ProtectedBuffer {
    backing: Backing,
    len: usize,
    sealed_len: Option<usize>,
}

impl ProtectedBuffer {
    /// Returns an empty protected buffer without allocating.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            backing: Backing::Fallback(Zeroizing::new(Vec::new())),
            len: 0,
            sealed_len: None,
        }
    }

    /// Allocates `length` zero bytes and aborts on an unrecoverable OOM.
    ///
    /// Use [`Self::try_zeroed`] when the caller can propagate an allocation
    /// error. This wrapper never returns a buffer whose logical length exceeds
    /// its backing allocation.
    #[must_use]
    pub fn zeroed(length: usize) -> Self {
        Self::try_zeroed(length).unwrap_or_else(|_| {
            let layout = std::alloc::Layout::array::<u8>(length)
                .unwrap_or_else(|_| std::alloc::Layout::new::<u8>());
            std::alloc::handle_alloc_error(layout);
        })
    }

    /// Allocates `length` zero bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedError::AllocationFailed`] when neither locked nor
    /// zeroizing fallback storage can satisfy the request.
    pub fn try_zeroed(length: usize) -> Result<Self, ProtectedError> {
        if length == 0 {
            return Ok(Self::empty());
        }
        #[cfg(windows)]
        if let Ok(buffer) = win_security::LockedBuffer::new(length) {
            return Ok(Self {
                backing: Backing::Locked(buffer),
                len: length,
                sealed_len: None,
            });
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(length)
            .map_err(|_| ProtectedError::AllocationFailed)?;
        PINNED_FALLBACK_USED.store(true, Ordering::Relaxed);
        // Fallback storage keeps `Vec::len()` equal to its allocation capacity.
        // The logical plaintext length is stored separately; spare zero bytes
        // let the AEAD implementation append a tag without a second copy.
        let capacity = bytes.capacity();
        bytes.resize(capacity, 0);
        Ok(Self {
            backing: Backing::Fallback(bytes),
            len: length,
            sealed_len: None,
        })
    }

    /// Copies `bytes` into protected storage and aborts on an unrecoverable OOM.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::try_from_slice(bytes).unwrap_or_else(|_| {
            let layout = std::alloc::Layout::array::<u8>(bytes.len())
                .unwrap_or_else(|_| std::alloc::Layout::new::<u8>());
            std::alloc::handle_alloc_error(layout);
        })
    }

    /// Copies `bytes` into protected storage.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedError::AllocationFailed`] when protected storage
    /// cannot hold the input.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, ProtectedError> {
        let mut buffer = Self::try_zeroed(bytes.len())?;
        buffer.as_mut().copy_from_slice(bytes);
        Ok(buffer)
    }

    /// Returns the number of logical plaintext bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the logical plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrows the logical plaintext bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.deref()
    }

    /// Returns whether the backing pages are currently pinned by `VirtualLock`.
    ///
    /// This can be `false` when Windows refuses the lock or on other platforms.
    /// The fallback still zeroizes its allocation on drop.
    #[must_use]
    pub fn is_memory_locked(&self) -> bool {
        #[cfg(windows)]
        {
            matches!(&self.backing, Backing::Locked(_))
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Returns whether the backing bytes are currently DPAPI-encrypted.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.sealed_len.is_some()
    }

    fn allocated_slice(&self) -> &[u8] {
        match &self.backing {
            #[cfg(windows)]
            Backing::Locked(buffer) => buffer.as_slice(),
            Backing::Fallback(bytes) => bytes,
        }
    }

    fn allocated_slice_mut(&mut self) -> &mut [u8] {
        match &mut self.backing {
            #[cfg(windows)]
            Backing::Locked(buffer) => buffer.as_mut_slice(),
            Backing::Fallback(bytes) => bytes,
        }
    }

    fn allocate_larger(&mut self, required: usize) -> Result<(), ProtectedError> {
        let new_capacity = required
            .checked_next_power_of_two()
            .ok_or(ProtectedError::AllocationFailed)?
            .max(64 * 1024);
        #[cfg(windows)]
        if let Ok(mut locked) = win_security::LockedBuffer::new(new_capacity) {
            locked.as_mut_slice()[..self.len].copy_from_slice(&self.allocated_slice()[..self.len]);
            self.backing = Backing::Locked(locked);
            return Ok(());
        }
        let mut fallback = Zeroizing::new(Vec::new());
        fallback
            .try_reserve_exact(new_capacity)
            .map_err(|_| ProtectedError::AllocationFailed)?;
        PINNED_FALLBACK_USED.store(true, Ordering::Relaxed);
        fallback.extend_from_slice(&self.allocated_slice()[..self.len]);
        let capacity = fallback.capacity();
        fallback.resize(capacity, 0);
        self.backing = Backing::Fallback(fallback);
        Ok(())
    }

    fn reserve_additional(&mut self, additional: usize) -> Result<(), ProtectedError> {
        let required = self
            .len
            .checked_add(additional)
            .ok_or(ProtectedError::LengthOverflow)?;
        match &mut self.backing {
            #[cfg(windows)]
            Backing::Locked(buffer) if required <= buffer.len() => {}
            #[cfg(windows)]
            Backing::Locked(_) => return self.allocate_larger(required),
            Backing::Fallback(bytes) => {
                let current = bytes.len();
                bytes
                    .try_reserve(required.saturating_sub(current))
                    .map_err(|_| ProtectedError::AllocationFailed)?;
                let capacity = bytes.capacity();
                bytes.resize(capacity, 0);
            }
        }
        Ok(())
    }

    /// Resizes the logical plaintext, filling new bytes with `value`.
    pub fn resize(&mut self, new_len: usize, value: u8) -> Result<(), ProtectedError> {
        if self.is_sealed() {
            return Err(ProtectedError::Sealed);
        }
        if new_len > self.len {
            self.reserve_additional(new_len - self.len)?;
            let old_len = self.len;
            if new_len <= self.allocated_slice().len() {
                self.allocated_slice_mut()[old_len..new_len].fill(value);
                self.len = new_len;
                return Ok(());
            }
            return Err(ProtectedError::AllocationFailed);
        } else {
            self.truncate(new_len);
        }
        Ok(())
    }

    /// Shortens the buffer, zeroizing the removed bytes.
    pub fn truncate(&mut self, new_len: usize) {
        assert!(
            !self.is_sealed(),
            "cannot truncate DPAPI-encrypted protected memory"
        );
        if new_len < self.len {
            let old_len = self.len;
            self.allocated_slice_mut()[new_len..old_len].zeroize();
            self.len = new_len;
        }
    }

    /// Appends `bytes`.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), ProtectedError> {
        if self.is_sealed() {
            return Err(ProtectedError::Sealed);
        }
        self.reserve_additional(bytes.len())?;
        let old_len = self.len;
        let new_len = old_len
            .checked_add(bytes.len())
            .ok_or(ProtectedError::LengthOverflow)?;
        if new_len > self.allocated_slice().len() {
            return Err(ProtectedError::AllocationFailed);
        }
        self.allocated_slice_mut()[old_len..new_len].copy_from_slice(bytes);
        self.len = new_len;
        Ok(())
    }

    /// Inserts `bytes` at plaintext byte offset `index`.
    pub fn insert(&mut self, index: usize, bytes: &[u8]) -> Result<(), ProtectedError> {
        if self.is_sealed() {
            return Err(ProtectedError::Sealed);
        }
        assert!(index <= self.len, "insert index is outside the buffer");
        self.reserve_additional(bytes.len())?;
        let old_len = self.len;
        let new_len = old_len
            .checked_add(bytes.len())
            .ok_or(ProtectedError::LengthOverflow)?;
        if new_len > self.allocated_slice().len() {
            return Err(ProtectedError::AllocationFailed);
        }
        let storage = self.allocated_slice_mut();
        storage.copy_within(index..old_len, index + bytes.len());
        storage[index..index + bytes.len()].copy_from_slice(bytes);
        self.len = new_len;
        Ok(())
    }

    /// Removes plaintext bytes in `[start, end)`, zeroizing the removed span.
    pub fn remove_range(&mut self, start: usize, end: usize) {
        assert!(
            !self.is_sealed(),
            "cannot edit DPAPI-encrypted protected memory"
        );
        assert!(start <= end && end <= self.len, "invalid removal range");
        let old_len = self.len;
        let removed = end - start;
        let storage = self.allocated_slice_mut();
        storage.copy_within(end..old_len, start);
        let new_len = old_len - removed;
        storage[new_len..old_len].zeroize();
        self.len = new_len;
    }

    /// Encrypts the backing allocation in place with DPAPI
    /// `CryptProtectMemory` until [`Self::unseal`] is called.
    ///
    /// The logical bytes become inaccessible through the safe slice API while
    /// sealed. This protects idle content hidden from the UI, even inside pinned
    /// memory, without changing its cryptography.
    ///
    /// # Errors
    ///
    /// Returns an error if Windows DPAPI refuses the memory encryption.
    #[cfg(windows)]
    pub fn seal(&mut self) -> Result<(), win_security::SecurityError> {
        if self.is_sealed() {
            return Ok(());
        }
        let padded = self
            .len
            .max(1)
            .checked_add(31)
            .ok_or(win_security::SecurityError::AllocationFailed)?
            / 32
            * 32;
        let capacity = self.allocated_slice().len();
        if capacity < padded || !capacity.is_multiple_of(32) {
            let new_capacity = (padded.max(capacity).next_power_of_two().max(64 * 1024))
                .checked_next_multiple_of(32)
                .ok_or(win_security::SecurityError::AllocationFailed)?;
            #[cfg(windows)]
            if let Ok(mut locked) = win_security::LockedBuffer::new(new_capacity) {
                locked.as_mut_slice()[..self.len]
                    .copy_from_slice(&self.allocated_slice()[..self.len]);
                self.backing = Backing::Locked(locked);
            } else {
                let mut fallback = Zeroizing::new(vec![0u8; new_capacity]);
                PINNED_FALLBACK_USED.store(true, Ordering::Relaxed);
                fallback[..self.len].copy_from_slice(&self.allocated_slice()[..self.len]);
                self.backing = Backing::Fallback(fallback);
            }
        }
        let len = self.len;
        let slot_len = self.allocated_slice().len();
        self.allocated_slice_mut()[len..slot_len].zeroize();
        win_security::dpapi_protect_in_place(self.allocated_slice_mut())?;
        self.sealed_len = Some(slot_len);
        Ok(())
    }

    /// Reverses [`Self::seal`] in the same process and logon session.
    ///
    /// # Errors
    ///
    /// Returns an error if Windows DPAPI cannot decrypt the memory in place.
    #[cfg(windows)]
    pub fn unseal(&mut self) -> Result<(), win_security::SecurityError> {
        let Some(slot_len) = self.sealed_len else {
            return Ok(());
        };
        win_security::dpapi_unprotect_in_place(&mut self.allocated_slice_mut()[..slot_len])?;
        self.sealed_len = None;
        Ok(())
    }
}

impl Deref for ProtectedBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        assert!(
            !self.is_sealed(),
            "DPAPI-encrypted protected memory must be unsealed before access"
        );
        &self.allocated_slice()[..self.len]
    }
}

impl DerefMut for ProtectedBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        assert!(
            !self.is_sealed(),
            "DPAPI-encrypted protected memory must be unsealed before access"
        );
        let len = self.len;
        &mut self.allocated_slice_mut()[..len]
    }
}

impl AsRef<[u8]> for ProtectedBuffer {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl AsMut<[u8]> for ProtectedBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self
    }
}

impl chacha20poly1305::aead::Buffer for ProtectedBuffer {
    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), chacha20poly1305::aead::Error> {
        ProtectedBuffer::extend_from_slice(self, other).map_err(|_| chacha20poly1305::aead::Error)
    }

    fn truncate(&mut self, len: usize) {
        ProtectedBuffer::truncate(self, len);
    }
}

impl Write for ProtectedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.is_sealed() {
            return Err(io::Error::other(
                "cannot write into DPAPI-encrypted protected memory",
            ));
        }
        self.extend_from_slice(bytes)
            .map(|()| bytes.len())
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl fmt::Debug for ProtectedBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtectedBuffer")
            .field("len", &self.len)
            .field("capacity", &self.allocated_slice().len())
            .field("locked", &self.is_memory_locked())
            .field("sealed", &self.is_sealed())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grow_insert_remove_and_drop_are_protected() {
        let mut buffer = ProtectedBuffer::zeroed(3);
        buffer.copy_from_slice(b"abc");
        buffer.extend_from_slice(b"def").unwrap();
        buffer.insert(3, b"-grow-").unwrap();
        assert_eq!(&*buffer, b"abc-grow-def");
        buffer.remove_range(3, 9);
        buffer.resize(20, b'.').unwrap();
        assert_eq!(&buffer[..8], b"abcdef..");
        buffer.truncate(4);
        assert_eq!(&*buffer, b"abcd");
        assert!(buffer.is_memory_locked());
        let debug = format!("{buffer:?}");
        assert!(!debug.contains("abcd"));
    }

    #[test]
    fn fallible_constructors_never_report_an_unbacked_length() {
        let empty = ProtectedBuffer::try_zeroed(0).unwrap();
        assert!(empty.is_empty());
        let copied = ProtectedBuffer::try_from_slice(b"secret").unwrap();
        assert_eq!(copied.as_slice(), b"secret");
        assert!(ProtectedBuffer::try_zeroed(usize::MAX).is_err());
    }

    #[test]
    fn sealed_buffer_rejects_all_mutating_io() {
        let mut buffer = ProtectedBuffer::zeroed(1);
        buffer.copy_from_slice(b"x");
        buffer.sealed_len = Some(buffer.len);
        assert!(buffer.extend_from_slice(b"y").is_err());
        assert!(buffer.write_all(b"z").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn sealing_hides_plaintext_in_place_and_unseal_restores_it() {
        let mut buffer = ProtectedBuffer::from_slice(b"sensitive editor text");
        assert!(buffer.is_memory_locked());
        buffer.seal().unwrap();
        assert!(buffer.is_sealed());
        assert!(!buffer
            .allocated_slice()
            .windows(8)
            .any(|window| window == b"sensitive"));
        buffer.unseal().unwrap();
        assert_eq!(&*buffer, b"sensitive editor text");
        assert!(buffer.is_memory_locked());
    }
}
