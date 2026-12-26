//! A complete set of matching destination containers is the commit point.
//! Before that, only freshly allocated destinations can be rolled back.
use crate::crypto::MasterKey;
use crate::mount::MountError;
use crate::vault_format::{self as vault_format, VaultMetadata};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const JOURNAL: &str = ".ciphersneaker-move";
const LIMIT: u64 = 64 * 1024 * 1024;
type Hash = [u8; 32];

#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    source: Option<(String, Hash)>,
    destination: String,
    previous: Option<Hash>,
    expected: Hash,
}

fn conflict() -> MountError {
    io::Error::other("move journal conflicts with disk contents; preserve the vault and inspect before continuing").into()
}

fn path(root: &Path, name: &str) -> Result<PathBuf, MountError> {
    if name.contains(['/', '\\', ':', '\0']) || !vault_format::has_vault_extension(Path::new(name))
    {
        return Err(MountError::InvalidPath);
    }
    Ok(root.join(name))
}

fn name(p: &Path) -> Result<String, MountError> {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or(MountError::InvalidPath)
}

fn digest(p: &Path) -> Result<Option<Hash>, MountError> {
    let mut file = match vault_format::open_regular_read(p) {
        Ok(file) => file,
        Err(vault_format::VaultError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None)
        }
        Err(vault_format::VaultError::NotRegularFile(_)) => return Err(conflict()),
        Err(error) => return Err(io::Error::other(error).into()),
    };
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(Some(hash.finalize().into()))
}

impl Record {
    pub(crate) fn new(old: Option<&Path>, new: &Path, bytes: &[u8]) -> Result<Self, MountError> {
        let source = match old {
            Some(p) if p != new => Some((name(p)?, digest(p)?.ok_or_else(conflict)?)),
            _ => None,
        };
        Ok(Self {
            source,
            destination: name(new)?,
            previous: digest(new)?,
            expected: Sha256::digest(bytes).into(),
        })
    }
}

fn journal_key(key: &MasterKey) -> Result<MasterKey, MountError> {
    Ok(MasterKey::from_secret(
        key.derive_subkey(None, b"CipherSneaker/move-journal/v1")?,
    ))
}

pub(crate) fn pending(root: &Path) -> io::Result<bool> {
    root.join(JOURNAL).try_exists()
}

pub(crate) fn begin(root: &Path, key: &MasterKey, records: &[Record]) -> Result<(), MountError> {
    if pending(root)?
        || records.is_empty()
        || (records.len() > 1 && records.iter().any(|r| r.previous.is_some()))
    {
        return Err(conflict());
    }
    let bytes = Zeroizing::new(serde_json::to_vec(records).map_err(io::Error::other)?);
    let meta = VaultMetadata::new(
        "move.json",
        bytes.len() as u64,
        vault_format::unix_timestamp_now()?,
        "application/json",
    )?;
    let encoded = vault_format::encrypt_bytes(&journal_key(key)?, &bytes, &meta)?;
    if encoded.len() as u64 > LIMIT || bytes.len() as u64 > LIMIT {
        return Err(io::Error::other("move journal too large").into());
    }
    vault_format::write_atomic_file(&root.join(JOURNAL), &encoded)?;
    Ok(())
}

pub(crate) struct RecoveryPlan {
    pub complete: bool,
    pub count: usize,
    remove: Vec<PathBuf>,
    histories: Vec<(PathBuf, PathBuf, bool)>,
}

pub(crate) fn plan(root: &Path, key: &MasterKey) -> Result<RecoveryPlan, MountError> {
    let journal = root.join(JOURNAL);
    let m = fs::symlink_metadata(&journal)?;
    if !m.is_file() || m.len() > LIMIT {
        return Err(conflict());
    }
    let key = journal_key(key)?;
    if vault_format::read_metadata_from_file(&key, &journal)?.original_size > LIMIT {
        return Err(conflict());
    }
    let data = vault_format::decrypt_file(&key, &journal)?;
    let records: Vec<Record> =
        serde_json::from_slice(data.plaintext()).map_err(io::Error::other)?;
    if records.is_empty() {
        return Err(conflict());
    }
    let mut complete = true;
    let mut rollback = Vec::new();
    let mut cleanup = Vec::new();
    let mut histories = Vec::new();
    let mut missing_source = false;
    // Finish all validation before touching either tree. Repeating a partially
    // completed cleanup or rollback is safe, including after a second crash.
    for record in &records {
        let dst = path(root, &record.destination)?;
        let current = digest(&dst)?;
        if current == Some(record.expected) {
            rollback.push(dst.clone());
        } else if current == record.previous {
            complete = false;
        } else {
            return Err(conflict());
        }
        if let Some((old, hash)) = &record.source {
            let src = path(root, old)?;
            histories.push((src.clone(), dst.clone(), record.previous.is_some()));
            match digest(&src)? {
                Some(actual) if actual == *hash => cleanup.push(src),
                None => missing_source = true,
                _ => return Err(conflict()),
            }
        }
    }
    if !complete
        && (missing_source || (records.len() > 1 && records.iter().any(|r| r.previous.is_some())))
    {
        return Err(conflict());
    }
    Ok(RecoveryPlan {
        complete,
        count: records.len(),
        histories,
        remove: if complete { cleanup } else { rollback },
    })
}

pub(crate) fn recover(root: &Path, key: &MasterKey) -> Result<Option<&'static str>, MountError> {
    if !pending(root)? {
        return Ok(None);
    }
    let recovery = plan(root, key)?;
    if recovery.complete {
        for (src, dst, replace) in recovery.histories {
            crate::versions::move_history(&src, &dst, key, replace)?;
        }
    }
    for file in recovery.remove {
        fs::remove_file(file)?;
    }
    fs::remove_file(root.join(JOURNAL))?;
    Ok(Some(if recovery.complete {
        "Completed interrupted move."
    } else {
        "Rolled back interrupted move."
    }))
}
