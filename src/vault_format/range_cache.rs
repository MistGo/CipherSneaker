//! Session-local LRU of authenticated offsets. Never caches keys or content.
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{Read, Seek};
use std::path::Path;

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::protected::ProtectedBuffer;

use super::footer::{read_footer_seek, FooterInfo};
use super::header::HeaderContext;
use super::reader::decrypt_range_reader;
use super::{VaultError, VaultMetadata, BLOCK_PLAIN_SIZE};
use crate::crypto::MasterKey;

const LIMIT: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 32;
pub(super) fn fits(size: u64) -> bool {
    size.div_ceil(BLOCK_PLAIN_SIZE as u64) <= (LIMIT / 8) as u64
}

#[cfg(windows)]
pub(super) use crate::win_security::{file_version as version, FileVersion as Version};
#[cfg(not(windows))]
#[derive(PartialEq, Eq)]
pub(super) struct Version {
    volume: u32,
    id: u64,
}
#[cfg(not(windows))]
fn version(_: &File) -> Option<Version> {
    None
}

struct Entry {
    version: Version,
    header: [u8; 32],
    footer: FooterInfo,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.footer.offsets.zeroize();
    }
}

#[derive(Default)]
pub(crate) struct RangeCache {
    entries: VecDeque<Entry>,
    #[cfg(test)]
    hits: usize,
}

impl RangeCache {
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn read(
        &mut self,
        key: &MasterKey,
        path: &Path,
        offset: u64,
        length: u64,
    ) -> Result<(VaultMetadata, ProtectedBuffer), VaultError> {
        let mut options = OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Keep the opened version immutable for this read, allow atomic replacement.
            options.share_mode(1 | 4);
        }
        let mut file = options.read(true).open(path)?;
        let cache = version(&file).map(|v| (self, v));
        decrypt_range_reader(key, &mut file, offset, length, cache)
    }

    pub(super) fn lookup<R: Read + Seek + ?Sized>(
        &mut self,
        reader: &mut R,
        context: &HeaderContext,
        meta: &VaultMetadata,
        version: Version,
    ) -> Result<&FooterInfo, VaultError> {
        let header: [u8; 32] = Sha256::digest(&context.encrypted_header).into();
        if let Some(i) = self
            .entries
            .iter()
            .position(|e| e.version == version && e.header == header)
        {
            #[cfg(test)]
            {
                self.hits += 1;
            }
            let hit = self.entries.remove(i).expect("matched index");
            self.entries.push_front(hit);
        } else {
            self.entries
                .retain(|e| e.version.volume != version.volume || e.version.id != version.id);
            let footer = read_footer_seek(reader, context, meta)?;
            let bytes = footer.offsets.capacity() * 8;
            let mut used: usize = self
                .entries
                .iter()
                .map(|e| e.footer.offsets.capacity() * 8)
                .sum();
            while !self.entries.is_empty()
                && (self.entries.len() >= MAX_ENTRIES || used + bytes > LIMIT)
            {
                if let Some(e) = self.entries.pop_back() {
                    used -= e.footer.offsets.capacity() * 8;
                }
            }
            self.entries.push_front(Entry {
                version,
                header,
                footer,
            });
        }
        Ok(&self.entries[0].footer)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::crypto;
    use crate::vault_format::{decrypt_file_range, encrypt_bytes, write_atomic_file};
    use std::fs;
    use std::time::Instant;

    #[test]
    fn repeated_range_cost_and_invalidation() {
        let key = MasterKey::from_bytes([32; 32]);
        let mut random = [0; 12];
        crypto::fill_random(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("range-cost-{random:x?}.vault"));
        let size = 16 * 1024 * 1024;
        let meta = VaultMetadata::new("bench", size, 1, "application/octet-stream").unwrap();
        let data = vec![42; size as usize];
        let container = encrypt_bytes(&key, &data, &meta).unwrap();
        fs::write(&path, &container).unwrap();
        let mut cache = RangeCache::default();
        for cached in [false, true] {
            let start = Instant::now();
            for i in 0..128 {
                let offset = (i * 100003) % (size - 4096);
                let (_, bytes) = if cached {
                    cache.read(&key, &path, offset, 4096)
                } else {
                    decrypt_file_range(&key, &path, offset, 4096)
                }
                .unwrap();
                assert_eq!(
                    bytes.as_slice(),
                    &data[offset as usize..offset as usize + 4096]
                );
            }
            eprintln!(
                "16 MiB, 128 x 4 KiB, cached={cached}: {:?}",
                start.elapsed()
            );
        }
        assert_eq!(cache.hits, 127);
        assert_eq!(cache.entries.len(), 1);
        assert!(!fits(1 << 40));
        let mut corrupt = container.clone();
        let end = corrupt.len() - 5;
        corrupt[end] ^= 1;
        fs::write(&path, &corrupt).unwrap();
        assert!(cache.read(&key, &path, 0, 1).is_err());
        assert_eq!(cache.hits, 127);
        write_atomic_file(&path, &container).unwrap();
        assert_eq!(cache.read(&key, &path, 0, 1).unwrap().1[0], 42);
        assert_eq!(cache.hits, 127);
        cache.clear();
        assert!(cache.entries.is_empty());
        fs::remove_file(path).unwrap();
    }
}
