//! Bind confirmed deletions to the imported object and its verified container.
use crate::{crypto::MasterKey, vault_format::decrypt_to_writer};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use std::path::{Path, PathBuf};
use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};
use zeroize::Zeroizing;

pub(super) type SourceSnapshot = std::collections::HashMap<PathBuf, Receipt>;
pub(crate) struct Receipt {
    id: (u32, u32, u32),
    metadata: Metadata,
    container: PathBuf,
    expected: crate::vault_format::VaultMetadata,
}

pub(super) fn check_location(source: &Path, vault: &Path) -> io::Result<()> {
    let source = source.canonicalize()?;
    let vault = vault.canonicalize()?;
    if source.starts_with(&vault) || vault.starts_with(&source) {
        return Err(io::Error::other("source and vault overlap"));
    }
    Ok(())
}

pub(super) fn plain_directory(meta: &Metadata) -> bool {
    meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
}

fn identify(file: &File, dir: bool) -> io::Result<(u32, u32, u32)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a live handle and info is writable.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(io::Error::other)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || file.metadata()?.is_dir() != dir
    {
        return Err(io::Error::other("reparse point or unexpected file type"));
    }
    if !dir && info.nNumberOfLinks != 1 {
        return Err(io::Error::other("expected exactly one hard link"));
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

pub(super) fn dispose(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the buffer matches the selected class and lives through the call.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    }
    .map_err(io::Error::other)
}

fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0);
    o
}

impl Receipt {
    pub(super) fn capture(
        path: &Path,
        destination: &Path,
        expected: &crate::vault_format::VaultMetadata,
    ) -> io::Result<(File, Self)> {
        let f = options()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(path)?;
        let receipt = Self {
            id: identify(&f, expected.is_directory)?,
            expected: expected.clone(),
            metadata: f.metadata()?,
            container: destination.into(),
        };
        Ok((f, receipt))
    }

    fn check(&self, f: &File, dir: bool) -> io::Result<()> {
        let m = f.metadata()?;
        if self.id != identify(f, dir)?
            || (!dir
                && (m.len() != self.metadata.len() || m.modified()? != self.metadata.modified()?))
        {
            return Err(io::Error::other("source changed since import"));
        }
        Ok(())
    }

    pub(super) fn directory(&self, key: &MasterKey, path: &Path) -> io::Result<File> {
        let dir = options()
            .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .open(path)?;
        self.check(&dir, true)?;
        let meta = decrypt_to_writer(key, File::open(&self.container)?, io::sink())
            .map_err(io::Error::other)?;
        if !meta.is_directory || meta != self.expected {
            return Err(io::Error::other("invalid directory marker"));
        }
        Ok(dir)
    }

    #[allow(clippy::permissions_set_readonly_false)]
    pub(super) fn erase(&self, key: &MasterKey, path: &Path) -> io::Result<()> {
        let container = options()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&self.container)?;
        identify(&container, false)?;
        let attrs = options()
            .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .open(path)?;
        self.check(&attrs, false)?;
        let old = attrs.metadata()?.permissions();
        if old.readonly() {
            let mut writable = old.clone();
            writable.set_readonly(false);
            attrs.set_permissions(writable)?;
        }
        let result = (|| {
            let mut file = options()
                .access_mode(FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | DELETE.0)
                .share_mode(0)
                .open(path)?;
            self.check(&file, false)?;
            let mut compare = Compare(&mut file, Zeroizing::new(vec![0; 65536]));
            let meta =
                decrypt_to_writer(key, &container, &mut compare).map_err(io::Error::other)?;
            if meta != self.expected
                || meta.is_directory
                || meta.original_size != file.metadata()?.len()
            {
                return Err(io::Error::other("container metadata changed"));
            }
            self.check(&file, false)?;
            file.rewind()?;
            io::copy(&mut io::repeat(0).take(meta.original_size), &mut file)?;
            file.sync_all()?;
            dispose(&file)
        })();
        if result.is_err() && old.readonly() {
            attrs.set_permissions(old)?;
        }
        result
    }
}

struct Compare<'a>(&'a mut File, Zeroizing<Vec<u8>>);
impl Write for Compare<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.1.len());
        self.0.read_exact(&mut self.1[..n])?;
        if self.1[..n] != bytes[..n] {
            return Err(io::Error::other("contents differ from import"));
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
