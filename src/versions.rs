//! Per-document history and recoverable single-container publication.
//! The live ciphertext hash distinguishes an interrupted write from a commit
//! whose journal cleanup was interrupted. Never replay over a changed file.
use crate::{crypto::MasterKey, vault_format as vf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Error, Read, Result, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

use crate::protected::ProtectedBuffer;

const LIMIT: usize = 32 * 1024 * 1024;
const COUNT: usize = 10;
const HISTORY: &str = ".csversions-";
const LOG: &str = ".cswrite-";
const DRAFT: &str = ".csdraft-";
type Hash = [u8; 32];

fn invalid() -> Error {
    Error::other("Invalid or conflicting version data")
}
fn now() -> Result<u64> {
    vf::unix_timestamp_now().map_err(Error::other)
}
fn name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)
}
fn side(path: &Path, prefix: &str) -> Result<PathBuf> {
    let id = Sha256::digest(name(path)?.to_lowercase().as_bytes());
    Ok(path.with_file_name(format!("{prefix}{id:x}")))
}
pub(crate) fn is_history(s: &str) -> bool {
    s.strip_prefix(HISTORY)
        .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn regular(path: &Path) -> Result<u64> {
    Ok(vf::open_regular_read(path)
        .map_err(Error::other)?
        .metadata()?
        .len())
}
fn digest(path: &Path) -> Result<Option<Hash>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut file = vf::open_regular_read(path).map_err(Error::other)?;
    let mut sha = Sha256::new();
    io::copy(&mut file, &mut sha)?;
    Ok(Some(sha.finalize().into()))
}

fn subkey(key: &MasterKey, id: &str) -> Result<MasterKey> {
    Ok(MasterKey::from_secret(
        key.derive_subkey(None, format!("CipherSneaker/versions/v1/{id}").as_bytes())
            .map_err(Error::other)?,
    ))
}
fn encode(path: &Path, key: &MasterKey, data: &[u8]) -> Result<Vec<u8>> {
    let meta = vf::VaultMetadata::new(
        "record.bin",
        data.len() as u64,
        now()?,
        "application/octet-stream",
    )
    .map_err(Error::other)?;
    vf::encrypt_bytes(&subkey(key, name(path)?)?, data, &meta).map_err(Error::other)
}
fn decode(path: &Path, id: &str, key: &MasterKey, max: u64) -> Result<ProtectedBuffer> {
    let mut file = vf::open_regular_read(path).map_err(Error::other)?;
    if file.metadata()?.len() > max + 1024 * 1024 {
        return Err(invalid());
    }
    let key = subkey(key, id)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    if vf::read_metadata_from_bytes(&key, &raw)
        .map_err(Error::other)?
        .original_size
        > max
    {
        return Err(invalid());
    }
    Ok(vf::decrypt_bytes(&key, &raw)
        .map_err(Error::other)?
        .into_parts()
        .1)
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Version {
    pub time: u64,
    pub label: String,
    pub size: u64,
    #[serde(skip)]
    bytes: Vec<u8>,
}
fn unpack(data: &[u8]) -> Result<Vec<Version>> {
    let n = u32::from_le_bytes(
        data.get(..4)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?,
    ) as usize;
    if n > 65536 {
        return Err(invalid());
    }
    let mut list: Vec<Version> =
        serde_json::from_slice(data.get(4..4 + n).ok_or_else(invalid)?).map_err(Error::other)?;
    let mut rest = data.get(4 + n..).ok_or_else(invalid)?;
    if list.len() > COUNT || rest.len() > LIMIT {
        return Err(invalid());
    }
    for v in &mut list {
        let size = usize::try_from(v.size).map_err(Error::other)?;
        v.bytes = rest.get(..size).ok_or_else(invalid)?.to_vec();
        rest = &rest[size..];
    }
    if !rest.is_empty() {
        return Err(invalid());
    }
    Ok(list)
}
pub(crate) fn verify_archive(path: &Path, id: &str, key: &MasterKey) -> Result<()> {
    unpack(&decode(path, id, key, (LIMIT + 65540) as u64)?)?;
    Ok(())
}
pub(crate) fn list(target: &Path, key: &MasterKey) -> Result<Vec<Version>> {
    let path = side(target, HISTORY)?;
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    unpack(&decode(&path, name(&path)?, key, (LIMIT + 65540) as u64)?)
}
fn save_list(target: &Path, key: &MasterKey, list: &[Version]) -> Result<()> {
    let path = side(target, HISTORY)?;
    let header = Zeroizing::new(serde_json::to_vec(list).map_err(Error::other)?);
    let mut data = Zeroizing::new(Vec::new());
    data.extend_from_slice(&(header.len() as u32).to_le_bytes());
    data.extend_from_slice(&header);
    for v in list {
        data.extend_from_slice(&v.bytes);
    }
    vf::write_atomic_file(&path, &encode(&path, key, &data)?).map_err(Error::other)
}
fn trim(list: &mut Vec<Version>, limit: usize) {
    let mut total = 0;
    for (i, v) in list.iter().enumerate() {
        total += v.bytes.len();
        if i >= COUNT || total > limit {
            list.truncate(i);
            break;
        }
    }
}

pub(crate) fn snapshot(target: &Path, key: &MasterKey, label: &str) -> Result<()> {
    if label.chars().count() > 80 {
        return Err(Error::other("Use at most 80 characters."));
    }
    let size = regular(target)?;
    let meta = vf::read_metadata_from_file(key, target).map_err(Error::other)?;
    if meta.is_expired(now()?) || meta.is_directory {
        return Err(invalid());
    }
    if size > LIMIT as u64 || meta.original_size > LIMIT as u64 {
        return if label.is_empty() {
            Ok(())
        } else {
            Err(Error::other("Document exceeds the 32 MiB version limit."))
        };
    }
    if meta.original_size == 0 && label.is_empty() {
        return Ok(());
    }
    let bytes = fs::read(target)?;
    vf::decrypt_bytes(key, &bytes).map_err(Error::other)?;
    let mut list = list(target, key)?;
    if label.is_empty() && list.first().is_some_and(|v| v.bytes == bytes) {
        return Ok(());
    }
    list.insert(
        0,
        Version {
            time: now()?,
            label: label.into(),
            size,
            bytes,
        },
    );
    trim(&mut list, LIMIT);
    save_list(target, key, &list)
}

pub(crate) fn move_history(old: &Path, new: &Path, key: &MasterKey, replace: bool) -> Result<()> {
    let path = side(old, HISTORY)?;
    if path.try_exists()? {
        if !replace {
            save_list(new, key, &list(old, key)?)?;
        }
        fs::remove_file(path)?;
    }
    Ok(())
}
pub(crate) fn delete(target: &Path) -> Result<()> {
    delete_with_progress(target, &mut |_| Ok(()))
}

/// Deletes a container and its history sidecar. Progress is reported only for
/// bytes actually overwritten in the live container; the sidecar is unlinked
/// as before.
pub(crate) fn delete_with_progress(
    target: &Path,
    progress: &mut dyn FnMut(usize) -> io::Result<()>,
) -> Result<()> {
    vf::secure_delete_file_with_progress(target, progress).map_err(|error| match error {
        vf::VaultError::Io(error) => error,
        other => Error::other(other),
    })?;
    let history = side(target, HISTORY)?;
    if history.try_exists()? {
        vf::unlink_regular_file(&history).map_err(Error::other)?;
    }
    Ok(())
}

pub(crate) fn restore(target: &Path, key: &MasterKey, v: &Version) -> Result<()> {
    let mut current = vf::read_metadata_from_file(key, target).map_err(Error::other)?;
    if current.is_expired(now()?) || current.is_directory {
        return Err(invalid());
    }
    let old = vf::decrypt_bytes(key, &v.bytes).map_err(Error::other)?;
    current.original_size = old.plaintext().len() as u64;
    current.expires_at = match (current.expires_at, old.metadata().expires_at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let encoded = vf::encrypt_bytes(key, old.plaintext(), &current).map_err(Error::other)?;
    write(target, key, &encoded)
}

#[derive(Serialize, Deserialize, Clone)]
struct Record {
    file: String,
    path: String,
    previous: Option<Hash>,
    expected: Hash,
    expires: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Status {
    Completed,
    Interrupted,
    Recoverable,
    Expired,
    Conflict,
}

#[derive(Clone)]
pub(crate) struct Recovery {
    pub target: PathBuf,
    pub path: String,
    pub status: Status,
    record: Record,
}
fn inspect(log: &Path, key: &MasterKey) -> Result<Recovery> {
    let record: Record =
        serde_json::from_slice(&decode(log, name(log)?, key, 65536)?).map_err(Error::other)?;
    vf::validate_original_name(&record.file).map_err(Error::other)?;
    let target = log.with_file_name(&record.file);
    if !vf::has_vault_extension(&target) || side(&target, LOG)? != log {
        return Err(invalid());
    }
    let draft = side(&target, DRAFT)?;
    let current = digest(&target)?;
    let time = now()?;
    let status = if record.expires.is_some_and(|t| t <= time) {
        Status::Expired
    } else if current == Some(record.expected) {
        Status::Completed
    } else if current != record.previous {
        Status::Conflict
    } else if digest(&draft)? == Some(record.expected) {
        vf::decrypt_stream(key, File::open(&draft)?, |_| Ok(())).map_err(Error::other)?;
        Status::Recoverable
    } else {
        Status::Interrupted
    };
    Ok(Recovery {
        target,
        path: record.path.clone(),
        status,
        record,
    })
}
pub(crate) fn pending(root: &Path) -> Result<bool> {
    for entry in fs::read_dir(root)? {
        if entry?.file_name().to_string_lossy().starts_with(LOG) {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn scan(root: &Path, key: &MasterKey) -> Result<Vec<Recovery>> {
    let mut rows = vec![];
    for e in fs::read_dir(root)? {
        let e = e?;
        if e.file_name().to_string_lossy().starts_with(LOG) {
            rows.push(inspect(&e.path(), key)?);
        }
    }
    Ok(rows)
}

impl Recovery {
    pub fn expired(&self, now: u64) -> bool {
        self.record.expires.is_some_and(|t| t <= now)
    }
    pub fn preview(&self, key: &MasterKey) -> Result<Zeroizing<String>> {
        let draft = side(&self.target, DRAFT)?;
        if self.status != Status::Recoverable || digest(&draft)? != Some(self.record.expected) {
            return Err(invalid());
        }
        let meta = vf::read_metadata_from_file(key, &draft).map_err(Error::other)?;
        let (_, bytes) = vf::decrypt_file_range(key, &draft, 0, 4096.min(meta.original_size))
            .map_err(Error::other)?;
        Ok(Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()))
    }
    fn check_virtual_path(&self, key: &MasterKey) -> Result<()> {
        if self.record.previous.is_some() {
            return Ok(());
        }
        let relative = self.path.to_lowercase();
        let root = self.target.parent().ok_or_else(invalid)?;
        for entry in fs::read_dir(root)? {
            let path = entry?.path();
            if !vf::has_vault_extension(&path) {
                continue;
            }
            regular(&path)?;
            let meta = vf::read_metadata_from_file(key, &path).map_err(Error::other)?;
            let other = meta.relative_path_str().to_lowercase();
            if other == relative
                || other.starts_with(&format!("{relative}/"))
                || (!meta.is_directory && relative.starts_with(&format!("{other}/")))
            {
                return Err(Error::other("A document now occupies this virtual path."));
            }
        }
        Ok(())
    }
    pub fn resolve(&self, key: &MasterKey, recover: bool) -> Result<()> {
        let log = side(&self.target, LOG)?;
        let fresh = inspect(&log, key)?;
        if fresh.record.expected != self.record.expected || fresh.status != self.status {
            return Err(invalid());
        }
        let draft = side(&self.target, DRAFT)?;
        if recover {
            if fresh.status != Status::Recoverable {
                return Err(invalid());
            }
            self.check_virtual_path(key)?;
            File::options().write(true).open(&draft)?.sync_all()?;
            if self.expired(now()?)
                || digest(&self.target)? != self.record.previous
                || digest(&draft)? != Some(self.record.expected)
            {
                return Err(invalid());
            }
            fs::rename(&draft, &self.target)?;
        } else if draft.try_exists()? {
            regular(&draft)?;
            fs::remove_file(draft)?;
        }
        fs::remove_file(log)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    Journal,
    History,
    Partial,
    Written,
    Synced,
    Published,
}
pub(crate) fn write(target: &Path, key: &MasterKey, data: &[u8]) -> Result<()> {
    publish(target, key, data, |_| Ok(()))
}
fn publish(
    target: &Path,
    key: &MasterKey,
    data: &[u8],
    mut after: impl FnMut(Step) -> Result<()>,
) -> Result<()> {
    let log = side(target, LOG)?;
    let draft = side(target, DRAFT)?;
    if log.try_exists()? || draft.try_exists()? {
        return Err(Error::other("Resolve the interrupted save before editing."));
    }
    let meta = vf::read_metadata_from_bytes(key, data).map_err(Error::other)?;
    if meta.is_expired(now()?) {
        return Err(invalid());
    }
    let record = Record {
        file: name(target)?.into(),
        path: meta.relative_path_str().into(),
        previous: digest(target)?,
        expected: Sha256::digest(data).into(),
        expires: meta.expires_at,
    };
    let json = Zeroizing::new(serde_json::to_vec(&record).map_err(Error::other)?);
    vf::write_atomic_file(&log, &encode(&log, key, &json)?).map_err(Error::other)?;
    let mut created = false;
    let result = (|| {
        after(Step::Journal)?;
        if record.previous.is_some() {
            snapshot(target, key, "")?;
        }
        after(Step::History)?;
        let mut out = File::create_new(&draft)?;
        created = true;
        let (first, last) = data.split_at(data.len() / 2);
        out.write_all(first)?;
        after(Step::Partial)?;
        out.write_all(last)?;
        after(Step::Written)?;
        out.sync_all()?;
        drop(out);
        after(Step::Synced)?;
        if meta.is_expired(now()?)
            || digest(target)? != record.previous
            || digest(&draft)? != Some(record.expected)
        {
            return Err(invalid());
        }
        vf::normalize_file_timestamps(&draft).map_err(Error::other)?;
        fs::rename(&draft, target)?;
        after(Step::Published)
    })();
    if result.is_err() && created && draft.try_exists()? {
        fs::remove_file(draft)?;
    }
    fs::remove_file(log)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        root: PathBuf,
        key: MasterKey,
        file: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let mut id = [0; 12];
            crate::crypto::fill_random(&mut id).unwrap();
            let root = std::env::temp_dir().join(format!("cs-revisions-{id:x?}"));
            fs::create_dir(&root).unwrap();
            let f = Self {
                file: root.join("test.vault"),
                root,
                key: MasterKey::generate().unwrap(),
            };
            fs::write(&f.file, f.data(b"old")).unwrap();
            f
        }
        fn data(&self, text: &[u8]) -> Vec<u8> {
            let meta =
                vf::VaultMetadata::new("note.md", text.len() as u64, now().unwrap(), "text/plain")
                    .unwrap();
            vf::encrypt_bytes(&self.key, text, &meta).unwrap()
        }
        fn read(&self) -> Vec<u8> {
            vf::decrypt_file(&self.key, &self.file)
                .unwrap()
                .plaintext()
                .to_vec()
        }
        fn crash(&self, at: Step) {
            // Unwind past the normal error-cleanup path, leaving only disk
            // state for the next scan (including a torn payload at Partial).
            let data = self.data(b"new");
            let cut = std::panic::catch_unwind(|| {
                let _ = publish(&self.file, &self.key, &data, |step| {
                    if step == at {
                        panic!("simulated power loss");
                    }
                    Ok(())
                });
            });
            assert!(cut.is_err());
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn restart_after_each_write_boundary() {
        for step in [
            Step::Journal,
            Step::History,
            Step::Partial,
            Step::Written,
            Step::Synced,
            Step::Published,
        ] {
            let f = Fixture::new();
            f.crash(step);
            let mut rows = scan(&f.root, &f.key).unwrap();
            assert_eq!(rows.len(), 1);
            let row = rows.pop().unwrap();
            let recover = matches!(step, Step::Written | Step::Synced);
            if recover {
                assert_eq!(row.status, Status::Recoverable);
                assert_eq!(&**row.preview(&f.key).unwrap(), "new");
            } else if step == Step::Published {
                assert_eq!(row.status, Status::Completed);
            } else {
                assert_eq!(row.status, Status::Interrupted);
                assert!(row.resolve(&f.key, true).is_err());
            }
            assert_eq!(
                f.read(),
                if step == Step::Published {
                    b"new"
                } else {
                    b"old"
                }
            );
            row.resolve(&f.key, recover).unwrap();
            assert!(!pending(&f.root).unwrap());
            assert_eq!(
                f.read(),
                if step == Step::Published || recover {
                    b"new"
                } else {
                    b"old"
                }
            );
        }
    }

    #[test]
    fn full_disk_and_io_errors_preserve_live_document_and_allow_retry() {
        for code in [112, 1117] {
            for point in [
                Step::Journal,
                Step::History,
                Step::Partial,
                Step::Written,
                Step::Synced,
            ] {
                let f = Fixture::new();
                let data = f.data(b"new");
                let err = publish(&f.file, &f.key, &data, |step| {
                    if step == point {
                        Err(Error::from_raw_os_error(code))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
                assert_eq!(err.raw_os_error(), Some(code));
                assert_eq!(f.read(), b"old");
                assert!(!pending(&f.root).unwrap());
                write(&f.file, &f.key, &data).unwrap();
                assert_eq!(f.read(), b"new");
            }
        }
    }
    #[test]
    fn recovery_refuses_changed_destination_and_corrupt_journal() {
        let f = Fixture::new();
        f.crash(Step::Synced);
        let row = scan(&f.root, &f.key).unwrap().pop().unwrap();
        fs::write(&f.file, f.data(b"external")).unwrap();
        assert!(row.resolve(&f.key, true).is_err());
        assert_eq!(scan(&f.root, &f.key).unwrap()[0].status, Status::Conflict);
        fs::write(side(&f.file, LOG).unwrap(), b"torn").unwrap();
        assert!(scan(&f.root, &f.key).is_err());
        assert_eq!(f.read(), b"external");
    }
    #[test]
    fn doctor_marks_pending_save_as_invalid() {
        let f = Fixture::new();
        f.crash(Step::Synced);
        let report =
            crate::doctor::scan(&f.root, &f.key, false, &crate::doctor::Progress::default())
                .unwrap();
        assert_eq!(report.invalid, 1);
        assert!(!report.can_save());
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.contains("Recoverable")));
    }
    #[test]
    fn interrupted_create_cannot_duplicate_a_virtual_path() {
        let f = Fixture::new();
        fs::remove_file(&f.file).unwrap();
        f.crash(Step::Synced);
        let row = scan(&f.root, &f.key).unwrap().pop().unwrap();
        let other = f.root.join("different.vault");
        fs::write(&other, f.data(b"other")).unwrap();
        assert!(row.resolve(&f.key, true).is_err());
        assert!(!f.file.exists());
        fs::remove_file(other).unwrap();
        row.resolve(&f.key, true).unwrap();
        assert_eq!(f.read(), b"new");
    }
    #[test]
    fn encrypted_checkpoints_rotate_restore_and_expire() {
        let f = Fixture::new();
        for n in 0..12 {
            snapshot(&f.file, &f.key, &format!("private {n}")).unwrap();
        }
        let mut versions = list(&f.file, &f.key).unwrap();
        assert_eq!(versions.len(), COUNT);
        assert_eq!(versions.last().unwrap().label, "private 2");
        let archive = side(&f.file, HISTORY).unwrap();
        assert!(!fs::read(&archive)
            .unwrap()
            .windows(7)
            .any(|s| s == b"private"));
        assert!(list(&f.file, &MasterKey::generate().unwrap()).is_err());
        trim(&mut versions, fs::metadata(&f.file).unwrap().len() as usize);
        assert_eq!(versions.len(), 1);
        write(&f.file, &f.key, &f.data(b"changed")).unwrap();
        restore(&f.file, &f.key, &versions[0]).unwrap();
        assert_eq!(f.read(), b"old");
        let meta = vf::VaultMetadata::new("note.md", 3, 1, "text/plain")
            .unwrap()
            .with_expires_at(2)
            .unwrap();
        fs::write(&f.file, vf::encrypt_bytes(&f.key, b"old", &meta).unwrap()).unwrap();
        assert!(restore(&f.file, &f.key, &versions[0]).is_err());
        delete(&f.file).unwrap();
        assert!(!archive.exists());
    }

    #[test]
    fn aes_history_keeps_ciphertext_readable_and_restores_plaintext() {
        let f = Fixture::new();
        let meta = vf::VaultMetadata::new("note.md", 7, now().unwrap(), "text/plain").unwrap();
        let options = vf::EncryptOptions {
            suite: vf::CipherSuite::Aes256Gcm,
            ..vf::EncryptOptions::default()
        };
        let first = vf::encrypt_bytes_with_options(&f.key, b"aes one", &meta, options).unwrap();
        fs::write(&f.file, &first).unwrap();
        let meta_two = vf::VaultMetadata::new("note.md", 7, now().unwrap(), "text/plain").unwrap();
        let second =
            vf::encrypt_bytes_with_options(&f.key, b"aes two", &meta_two, options).unwrap();
        write(&f.file, &f.key, &second).unwrap();

        let history = list(&f.file, &f.key).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(&history[0].bytes[..8], &vf::MAGIC);
        assert_eq!(
            u16::from_be_bytes(history[0].bytes[64..66].try_into().unwrap()),
            2
        );
        assert_eq!(f.read(), b"aes two");
        restore(&f.file, &f.key, &history[0]).unwrap();
        assert_eq!(f.read(), b"aes one");
        assert!(delete(&f.file).is_ok());
    }
}
