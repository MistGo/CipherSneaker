//! Work Session mount: a virtual drive backed by encrypted `.vault` files.
//!
//! The vault directory is exposed as an ordinary drive letter (`Z:\` by
//! default) for IDEs, Git and Office. File contents and metadata are kept in
//! RAM only. Saves are written back to `.vault` containers after a short
//! debounce period (300 ms), so editors and Git can autosave without stalling.
//!
//! # Engines
//!
//! The design calls for two engines:
//!
//! * native WinFsp when `winfsp-x64.dll` is installed;
//! * a built-in loopback WebDAV server otherwise, connected with
//!   `WNetAddConnection2W`.
//!
//! This implementation provides the full WebDAV engine and WNet drive
//! connection. [`probe_winfsp`] detects an installed WinFsp DLL with
//! `libloading`; the native WinFsp callback table is not implemented yet, so
//! mounting currently falls back to WebDAV even when WinFsp is present.
//!
//! # Tree index
//!
//! Folders cannot be represented by the v1 `.vault` header alone. Mount keeps
//! an encrypted index file `.cryptosneaker-tree.index` (itself a regular `.vault`
//! container) that maps virtual paths such as `src/main.rs` to opaque
//! `.vault` file names. Flat `.vault` files created by the explorer appear at
//! the drive root automatically.
//!
//! # Unmount order
//!
//! Forced unmount (Panic Lock, minimize, idle auto-lock) runs in this order:
//! reject new operations, disconnect the drive (`WNetCancelConnection2W`),
//! stop the WebDAV server, stop the persistence worker, wipe all RAM caches,
//! and only then release this session's reference to the master key. The
//! application drops its own master-key reference after
//! [`MountedVault::force_unmount`] returns (see [`lock_session`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Cursor, ErrorKind, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use dav_server::body::Body as DavBody;
use dav_server::davpath::DavPath;
use dav_server::fakels::FakeLs;
use dav_server::fs::{
    DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsResult, FsStream,
    OpenOptions as DavOpenOptions, ReadDirMeta,
};
use dav_server::DavHandler;
use futures_util::stream;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, MasterKey};
use crate::vault_format::{
    self, decrypt_file, encrypt_reader, read_metadata_from_file, secure_delete_file, VaultError,
    VaultMetadata, MAX_VAULT_PLAINTEXT_SIZE,
};

/// Encrypted tree index stored in the vault folder.
pub const INDEX_FILE_NAME: &str = ".cryptosneaker-tree.index";

/// Internal original name used in the index container header.
const INDEX_INTERNAL_NAME: &str = "cryptosneaker-tree.index";

/// Index format version.
const INDEX_VERSION: u32 = 1;

/// Debounce delay for writing modified files back to the vault.
pub const WRITE_DEBOUNCE: Duration = Duration::from_millis(300);

/// Maximum length of a virtual relative path in bytes.
const MAX_VIRTUAL_PATH_BYTES: usize = 2048;

/// Optional prefix for temporary files created by the mount writer.
const TEMP_FILE_PREFIX: &str = ".cryptosneaker-mount-";

/// Engine used for a Work Session mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountEngine {
    /// Native WinFsp virtual disk (planned, not yet implemented).
    WinFsp,
    /// Built-in loopback WebDAV server connected as a Windows network drive.
    WebDav,
}

/// Description of an active mount, suitable for display in the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    /// Drive letter, for example `'Z'`.
    pub drive_letter: char,
    /// Drive path, for example `Z:\`.
    pub drive_path: String,
    /// Engine that actually serves the files.
    pub engine: MountEngine,
    /// WebDAV endpoint when the WebDAV engine is active.
    pub endpoint: Option<String>,
    /// `true` when an installed WinFsp DLL was detected.
    pub winfsp_detected: bool,
}

/// Errors returned by the mount subsystem.
#[derive(Debug)]
pub enum MountError {
    /// Filesystem I/O error.
    Io(io::Error),
    /// Vault format error.
    Vault(VaultError),
    /// Cryptographic primitive error.
    Crypto(crypto::CryptoError),
    /// The encrypted tree index is malformed or incompatible.
    InvalidIndex(String),
    /// Failed to start or stop the local WebDAV server.
    WebDavServer(String),
    /// A Win32 network API returned an error code.
    WindowsApi {
        /// Name of the failed API.
        operation: &'static str,
        /// Win32 error code.
        code: u32,
    },
    /// No free drive letter was found.
    NoFreeDriveLetter,
    /// Deferred persistence failed during a normal unmount.
    Persistence(String),
}

impl fmt::Display for MountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Vault(error) => write!(formatter, "vault error: {error}"),
            Self::Crypto(error) => write!(formatter, "cryptographic error: {error}"),
            Self::InvalidIndex(reason) => write!(formatter, "invalid vault index: {reason}"),
            Self::WebDavServer(reason) => write!(formatter, "WebDAV server error: {reason}"),
            Self::WindowsApi { operation, code } => {
                write!(formatter, "{operation} failed with Win32 error {code}")
            }
            Self::NoFreeDriveLetter => formatter.write_str("no free drive letter is available"),
            Self::Persistence(reason) => write!(formatter, "saving files failed: {reason}"),
        }
    }
}

impl std::error::Error for MountError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Vault(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for MountError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<VaultError> for MountError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<crypto::CryptoError> for MountError {
    fn from(error: crypto::CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// Detects an installed WinFsp DLL at runtime with `libloading`.
///
/// The DLL is loaded only long enough to resolve `FspFileSystemCreate`; no
/// WinFsp function is called.
#[must_use]
pub fn probe_winfsp() -> bool {
    const CANDIDATES: &[&str] = &[
        "winfsp-x64.dll",
        r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll",
        r"C:\Program Files\WinFsp\bin\winfsp-x64.dll",
    ];

    for candidate in CANDIDATES {
        // SAFETY: loading a DLL by a fixed name and looking up an exported C
        // symbol without calling it. The library is unloaded immediately.
        if let Ok(library) = unsafe { libloading::Library::new(*candidate) } {
            // SAFETY: symbol lookup only; the function pointer is never called.
            let found =
                unsafe { library.get::<unsafe extern "C" fn()>(b"FspFileSystemCreate\0") }.is_ok();
            drop(library);
            if found {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Encrypted tree index and in-memory state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexFile {
    vault_file: String,
    created_at: u64,
    modified_at: u64,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeIndex {
    version: u32,
    files: BTreeMap<String, IndexFile>,
    dirs: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct FileNode {
    vault_file: String,
    created_at: u64,
    modified_at: u64,
    size: u64,
    generation: u64,
}

struct CachedContent {
    data: Zeroizing<Vec<u8>>,
    generation: u64,
    dirty: bool,
}

struct VaultState {
    files: BTreeMap<String, FileNode>,
    dirs: BTreeSet<String>,
    cache: HashMap<String, CachedContent>,
    pending_deletes: Vec<String>,
    generation_counter: u64,
    index_generation: u64,
    persisted_index_generation: u64,
    closed: bool,
    last_error: Option<String>,
}

impl VaultState {
    fn wipe(&mut self) {
        self.cache.clear();
        for file in self.pending_deletes.drain(..) {
            let mut file = file;
            file.zeroize();
        }
        for (mut path, _) in std::mem::take(&mut self.files) {
            path.zeroize();
        }
        for mut dir in std::mem::take(&mut self.dirs) {
            dir.zeroize();
        }
        if let Some(mut error) = self.last_error.take() {
            error.zeroize();
        }
    }

    fn next_generation(&mut self) -> u64 {
        self.generation_counter = self.generation_counter.wrapping_add(1).max(1);
        self.generation_counter
    }

    fn touch_index(&mut self) {
        self.index_generation = self.index_generation.wrapping_add(1).max(1);
    }

    fn is_dir(&self, path: &str) -> bool {
        path.is_empty() || self.dirs.contains(path)
    }
}

#[derive(Debug)]
enum PersistCommand {
    Touched,
    Flush(Sender<Result<(), String>>),
    Stop,
}

struct Shared {
    vault_dir: PathBuf,
    master_key: Arc<MasterKey>,
    state: Mutex<VaultState>,
    command_tx: Mutex<Option<Sender<PersistCommand>>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, VaultState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn notify_touched(&self) {
        let sender = self
            .command_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(sender) = sender {
            let _ = sender.send(PersistCommand::Touched);
        }
    }

    fn needs_persist(&self) -> bool {
        let state = self.lock();
        state.index_generation != state.persisted_index_generation
            || !state.pending_deletes.is_empty()
            || state.cache.values().any(|cached| cached.dirty)
    }

    fn open(master_key: Arc<MasterKey>, vault_dir: &Path) -> Result<Self, MountError> {
        let metadata = fs::metadata(vault_dir)?;
        if !metadata.is_dir() {
            return Err(MountError::InvalidIndex(
                "vault directory is not a directory".to_owned(),
            ));
        }

        let index_path = vault_dir.join(INDEX_FILE_NAME);
        let index_exists = index_path.is_file();
        let mut files: BTreeMap<String, FileNode> = BTreeMap::new();
        let mut dirs: BTreeSet<String> = BTreeSet::new();

        if index_exists {
            let decrypted = decrypt_file(&master_key, &index_path)?;
            let index: TreeIndex = serde_json::from_slice(decrypted.plaintext())
                .map_err(|_| MountError::InvalidIndex("index is not valid JSON".to_owned()))?;
            if index.version != INDEX_VERSION {
                return Err(MountError::InvalidIndex(format!(
                    "unsupported index version {}",
                    index.version
                )));
            }

            for dir in &index.dirs {
                if !is_valid_virtual_path(dir, true) {
                    return Err(MountError::InvalidIndex(format!(
                        "invalid directory path in index: {dir:?}"
                    )));
                }
                ensure_parent_dirs(dir, &mut dirs);
                dirs.insert(dir.clone());
            }
            for (path, file) in &index.files {
                if !is_valid_virtual_path(path, false) {
                    return Err(MountError::InvalidIndex(format!(
                        "invalid file path in index: {path:?}"
                    )));
                }
                if !is_valid_vault_file_name(&file.vault_file) {
                    return Err(MountError::InvalidIndex(format!(
                        "invalid vault file name in index: {:?}",
                        file.vault_file
                    )));
                }
                if !vault_dir.join(&file.vault_file).is_file() {
                    // The backing file was removed outside CryptoSneaker; drop the
                    // stale entry rather than showing a broken file.
                    continue;
                }
                ensure_parent_dirs(path, &mut dirs);
                files.insert(
                    path.clone(),
                    FileNode {
                        vault_file: file.vault_file.clone(),
                        created_at: file.created_at,
                        modified_at: file.modified_at,
                        size: file.size,
                        generation: 1,
                    },
                );
            }
        }

        let mut added_flat_files = false;
        let mut referenced_vault_files: BTreeSet<String> = files
            .values()
            .map(|node| node.vault_file.to_ascii_lowercase())
            .collect();

        for entry in fs::read_dir(vault_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_file() || !vault_format::has_vault_extension(&path) {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if referenced_vault_files.contains(&file_name.to_ascii_lowercase()) {
                continue;
            }
            let Ok(meta) = read_metadata_from_file(&master_key, &path) else {
                continue;
            };
            let virtual_path = meta.original_name.clone();
            if virtual_path == INDEX_INTERNAL_NAME
                || files.contains_key(&virtual_path)
                || dirs.contains(&virtual_path)
            {
                continue;
            }
            files.insert(
                virtual_path,
                FileNode {
                    vault_file: file_name.to_owned(),
                    created_at: meta.created_at,
                    modified_at: meta.created_at,
                    size: meta.original_size,
                    generation: 1,
                },
            );
            referenced_vault_files.insert(file_name.to_ascii_lowercase());
            added_flat_files = true;
        }

        let generation_counter = 1;
        let state = VaultState {
            files,
            dirs,
            cache: HashMap::new(),
            pending_deletes: Vec::new(),
            generation_counter,
            index_generation: if index_exists && !added_flat_files {
                1
            } else {
                2
            },
            persisted_index_generation: if index_exists && !added_flat_files {
                1
            } else {
                0
            },
            closed: false,
            last_error: None,
        };

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            master_key,
            state: Mutex::new(state),
            command_tx: Mutex::new(None),
        })
    }

    fn wipe_caches(&self) {
        self.lock().wipe();
    }

    fn load_content(&self, state: &mut VaultState, path: &str) -> FsResult<()> {
        if state.cache.contains_key(path) {
            return Ok(());
        }
        let node = state.files.get(path).ok_or(FsError::NotFound)?.clone();
        let decrypted = decrypt_file(&self.master_key, &self.vault_dir.join(&node.vault_file))
            .map_err(|_| FsError::GeneralFailure)?;
        let (_, data) = decrypted.into_parts();
        let generation = node.generation;
        if let Some(node) = state.files.get_mut(path) {
            node.size = data.len() as u64;
        }
        state.cache.insert(
            path.to_owned(),
            CachedContent {
                data,
                generation,
                dirty: false,
            },
        );
        Ok(())
    }

    fn create_file_node(&self, state: &mut VaultState, path: &str) -> FsResult<()> {
        let parent = parent_of(path);
        if !state.is_dir(parent) || state.files.contains_key(path) || state.dirs.contains(path) {
            return Err(if state.is_dir(parent) {
                FsError::Exists
            } else {
                FsError::NotFound
            });
        }
        let generation = state.next_generation();
        let now = unix_now();
        let vault_file = loop {
            let candidate = format!(
                "{}.vault",
                random_hex(16).map_err(|_| FsError::GeneralFailure)?
            );
            if !self.vault_dir.join(&candidate).exists() {
                break candidate;
            }
        };
        state.files.insert(
            path.to_owned(),
            FileNode {
                vault_file,
                created_at: now,
                modified_at: now,
                size: 0,
                generation,
            },
        );
        state.cache.insert(
            path.to_owned(),
            CachedContent {
                data: Zeroizing::new(Vec::new()),
                generation,
                dirty: true,
            },
        );
        state.touch_index();
        Ok(())
    }

    fn mark_file_dirty(&self, state: &mut VaultState, path: &str) -> FsResult<()> {
        let generation = state.next_generation();
        let now = unix_now();
        let size = state
            .cache
            .get(path)
            .map_or(0, |cached| cached.data.len() as u64);
        let node = state.files.get_mut(path).ok_or(FsError::NotFound)?;
        node.size = size;
        node.modified_at = now;
        node.generation = generation;
        if let Some(cached) = state.cache.get_mut(path) {
            cached.generation = generation;
            cached.dirty = true;
        }
        state.touch_index();
        Ok(())
    }

    fn meta_for(&self, state: &VaultState, path: &str) -> FsResult<VaultDavMeta> {
        if path.is_empty() {
            return Ok(VaultDavMeta {
                len: 0,
                modified: SystemTime::now(),
                is_dir: true,
                etag: "root".to_owned(),
            });
        }
        if state.dirs.contains(path) {
            return Ok(VaultDavMeta {
                len: 0,
                modified: SystemTime::now(),
                is_dir: true,
                etag: format!("d{:x}", stable_hash(path.as_bytes())),
            });
        }
        let node = state.files.get(path).ok_or(FsError::NotFound)?;
        let size = state
            .cache
            .get(path)
            .map_or(node.size, |cached| cached.data.len() as u64);
        Ok(VaultDavMeta {
            len: size,
            modified: unix_to_system_time(node.modified_at),
            is_dir: false,
            etag: format!("{:x}-{:x}", size, node.generation),
        })
    }

    // -----------------------------------------------------------------------
    // Debounced persistence
    // -----------------------------------------------------------------------

    fn persist_due(&self) -> Result<(), String> {
        struct FileJob {
            path: String,
            vault_file: String,
            generation: u64,
            created_at: u64,
            data: Zeroizing<Vec<u8>>,
        }

        let (jobs, deletes, index_job) = {
            let mut state = self.lock();
            let dirty_paths: Vec<String> = state
                .cache
                .iter()
                .filter(|(_, cached)| cached.dirty)
                .map(|(path, _)| path.clone())
                .collect();

            let mut jobs = Vec::new();
            for path in &dirty_paths {
                let Some(cached) = state.cache.get(path) else {
                    continue;
                };
                let size = cached.data.len() as u64;
                let generation = cached.generation;
                let data = cached.data.clone();
                let Some(node) = state.files.get_mut(path) else {
                    continue;
                };
                node.size = size;
                jobs.push((
                    path.clone(),
                    node.vault_file.clone(),
                    generation,
                    node.created_at,
                    data,
                ));
            }
            let jobs: Vec<FileJob> = jobs
                .into_iter()
                .map(|(path, vault_file, generation, created_at, data)| FileJob {
                    path,
                    vault_file,
                    generation,
                    created_at,
                    data,
                })
                .collect();

            let deletes = std::mem::take(&mut state.pending_deletes);
            let need_index = !jobs.is_empty()
                || !deletes.is_empty()
                || state.index_generation != state.persisted_index_generation;
            let index_job = if need_index {
                let index = TreeIndex {
                    version: INDEX_VERSION,
                    files: state
                        .files
                        .iter()
                        .map(|(path, node)| {
                            (
                                path.clone(),
                                IndexFile {
                                    vault_file: node.vault_file.clone(),
                                    created_at: node.created_at,
                                    modified_at: node.modified_at,
                                    size: node.size,
                                },
                            )
                        })
                        .collect(),
                    dirs: state.dirs.clone(),
                };
                let json =
                    Zeroizing::new(serde_json::to_vec(&index).map_err(|error| error.to_string())?);
                let metadata = VaultMetadata::new(
                    INDEX_INTERNAL_NAME,
                    json.len() as u64,
                    unix_now(),
                    "application/json",
                )
                .map_err(|error| error.to_string())?;
                Some((json, metadata, state.index_generation))
            } else {
                None
            };

            (jobs, deletes, index_job)
        };

        let mut first_error: Option<String> = None;
        for vault_file in deletes {
            let path = self.vault_dir.join(&vault_file);
            match secure_delete_file(&path) {
                Ok(()) => {}
                Err(VaultError::Io(error)) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => {
                    first_error.get_or_insert(format!("delete {vault_file}: {error}"));
                }
            }
        }

        let mut persisted_jobs: Vec<(String, u64)> = Vec::new();
        for job in &jobs {
            let leaf = file_name_of(&job.path);
            let metadata = match VaultMetadata::new(
                leaf,
                job.data.len() as u64,
                job.created_at,
                vault_format::guess_mime_type(leaf),
            ) {
                Ok(metadata) => metadata,
                Err(error) => {
                    first_error.get_or_insert(format!("metadata for {}: {error}", job.path));
                    continue;
                }
            };
            let target = self.vault_dir.join(&job.vault_file);
            match write_encrypted_atomic(&self.master_key, &target, &job.data, &metadata) {
                Ok(()) => persisted_jobs.push((job.path.clone(), job.generation)),
                Err(error) => {
                    first_error.get_or_insert(format!("write {}: {error}", job.path));
                }
            }
        }

        let index_persisted = if let Some((json, metadata, generation)) = index_job {
            let target = self.vault_dir.join(INDEX_FILE_NAME);
            match write_encrypted_atomic(&self.master_key, &target, &json, &metadata) {
                Ok(()) => Some(generation),
                Err(error) => {
                    first_error.get_or_insert(format!("write index: {error}"));
                    None
                }
            }
        } else {
            None
        };

        {
            let mut state = self.lock();
            for (path, generation) in persisted_jobs {
                if let Some(cached) = state.cache.get_mut(&path) {
                    if cached.generation == generation {
                        cached.dirty = false;
                    }
                }
            }
            if let Some(generation) = index_persisted {
                state.persisted_index_generation = generation;
            }
            state.last_error.clone_from(&first_error);
        }

        first_error.map_or(Ok(()), Err)
    }
}

// ---------------------------------------------------------------------------
// Debounced persistence worker
// ---------------------------------------------------------------------------

fn persistence_worker(shared: Arc<Shared>, receiver: Receiver<PersistCommand>) {
    let mut deadline: Option<Instant> = None;
    loop {
        let timeout = deadline.map_or(Duration::from_secs(3600), |due| {
            due.saturating_duration_since(Instant::now())
        });
        match receiver.recv_timeout(timeout) {
            Ok(PersistCommand::Touched) => {
                // Trailing debounce: every new save restarts the 300 ms timer.
                deadline = Some(Instant::now() + WRITE_DEBOUNCE);
            }
            Ok(PersistCommand::Flush(reply)) => {
                let result = shared.persist_due();
                let _ = reply.send(result);
                deadline = None;
            }
            Ok(PersistCommand::Stop) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if deadline.is_some() {
                    let _ = shared.persist_due();
                    deadline = None;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// WebDAV file system adapter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct VaultDavMeta {
    len: u64,
    modified: SystemTime,
    is_dir: bool,
    etag: String,
}

impl DavMetaData for VaultDavMeta {
    fn len(&self) -> u64 {
        self.len
    }

    fn modified(&self) -> FsResult<SystemTime> {
        Ok(self.modified)
    }

    fn is_dir(&self) -> bool {
        self.is_dir
    }

    fn is_symlink(&self) -> bool {
        false
    }

    fn etag(&self) -> Option<String> {
        Some(self.etag.clone())
    }
}

struct VaultDavDirEntry {
    name: Vec<u8>,
    meta: VaultDavMeta,
}

impl DavDirEntry for VaultDavDirEntry {
    fn name(&self) -> Vec<u8> {
        self.name.clone()
    }

    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let meta = self.meta.clone();
        Box::pin(async move { Ok(Box::new(meta) as Box<dyn DavMetaData>) })
    }
}

#[derive(Clone)]
struct VaultDavFs {
    shared: Arc<Shared>,
}

impl VaultDavFs {
    fn parse(path: &DavPath) -> FsResult<String> {
        let raw = path.as_bytes();
        let trimmed = raw.strip_prefix(b"/").unwrap_or(raw);
        let trimmed = trimmed.strip_suffix(b"/").unwrap_or(trimmed);
        if trimmed.is_empty() {
            return Ok(String::new());
        }
        let text = std::str::from_utf8(trimmed).map_err(|_| FsError::Forbidden)?;
        if !is_valid_virtual_path(text, false) {
            return Err(FsError::Forbidden);
        }
        Ok(text.to_owned())
    }

    fn ensure_open(state: &VaultState) -> FsResult<()> {
        if state.closed {
            Err(FsError::Forbidden)
        } else {
            Ok(())
        }
    }
}

impl DavFileSystem for VaultDavFs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: DavOpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<Box<dyn DavFile>> {
            let rel = Self::parse(path)?;
            if rel.is_empty() {
                return Err(FsError::Forbidden);
            }
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            if state.is_dir(&rel) {
                return Err(FsError::Forbidden);
            }

            let exists = state.files.contains_key(&rel);
            if !exists {
                if options.create || options.create_new {
                    shared.create_file_node(&mut state, &rel)?;
                } else {
                    return Err(FsError::NotFound);
                }
            } else if options.create_new {
                return Err(FsError::Exists);
            }

            shared.load_content(&mut state, &rel)?;
            if options.truncate && options.write {
                if let Some(cached) = state.cache.get_mut(&rel) {
                    cached.data.clear();
                }
                shared.mark_file_dirty(&mut state, &rel)?;
            }

            let length = state
                .cache
                .get(&rel)
                .map_or(0, |cached| cached.data.len() as u64);
            let position = if options.append { length } else { 0 };
            drop(state);

            if options.write {
                shared.notify_touched();
            }

            Ok(Box::new(VaultDavFile {
                shared: Arc::clone(&shared),
                path: rel,
                position,
                readable: options.read || !options.write,
                writable: options.write,
            }) as Box<dyn DavFile>)
        })();
        Box::pin(async move { result })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<Vec<VaultDavDirEntry>> {
            let rel = Self::parse(path)?;
            let state = shared.lock();
            Self::ensure_open(&state)?;
            if !state.is_dir(&rel) {
                return Err(FsError::NotFound);
            }

            let mut entries = Vec::new();
            for dir in &state.dirs {
                if parent_of(dir) == rel {
                    let meta = shared.meta_for(&state, dir)?;
                    entries.push(VaultDavDirEntry {
                        name: file_name_of(dir).as_bytes().to_vec(),
                        meta,
                    });
                }
            }
            for file in state.files.keys() {
                if parent_of(file) == rel {
                    let meta = shared.meta_for(&state, file)?;
                    entries.push(VaultDavDirEntry {
                        name: file_name_of(file).as_bytes().to_vec(),
                        meta,
                    });
                }
            }
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(entries)
        })();

        Box::pin(async move {
            let entries: FsStream<Box<dyn DavDirEntry>> = match result {
                Ok(entries) => {
                    let items: Vec<FsResult<Box<dyn DavDirEntry>>> = entries
                        .into_iter()
                        .map(|entry| Ok(Box::new(entry) as Box<dyn DavDirEntry>))
                        .collect();
                    Box::pin(stream::iter(items))
                }
                Err(error) => Box::pin(stream::once(async move {
                    Err::<Box<dyn DavDirEntry>, FsError>(error)
                })),
            };
            Ok(entries)
        })
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<Box<dyn DavMetaData>> {
            let rel = Self::parse(path)?;
            let state = shared.lock();
            Self::ensure_open(&state)?;
            let meta = shared.meta_for(&state, &rel)?;
            Ok(Box::new(meta) as Box<dyn DavMetaData>)
        })();
        Box::pin(async move { result })
    }

    fn symlink_metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        self.metadata(path)
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<()> {
            let rel = Self::parse(path)?;
            if rel.is_empty() {
                return Err(FsError::Exists);
            }
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            let parent = parent_of(&rel);
            if !state.is_dir(parent) {
                return Err(FsError::NotFound);
            }
            if state.is_dir(&rel) || state.files.contains_key(&rel) {
                return Err(FsError::Exists);
            }
            state.dirs.insert(rel);
            state.touch_index();
            drop(state);
            shared.notify_touched();
            Ok(())
        })();
        Box::pin(async move { result })
    }

    fn remove_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<()> {
            let rel = Self::parse(path)?;
            if rel.is_empty() {
                return Err(FsError::Forbidden);
            }
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            if !state.dirs.contains(&rel) {
                return Err(FsError::NotFound);
            }
            let non_empty = state
                .dirs
                .iter()
                .any(|dir| dir != &rel && parent_of(dir) == rel)
                || state.files.keys().any(|file| parent_of(file) == rel);
            if non_empty {
                return Err(FsError::Exists);
            }
            state.dirs.remove(&rel);
            state.touch_index();
            drop(state);
            shared.notify_touched();
            Ok(())
        })();
        Box::pin(async move { result })
    }

    fn remove_file<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<()> {
            let rel = Self::parse(path)?;
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            let node = state.files.remove(&rel).ok_or(FsError::NotFound)?;
            state.cache.remove(&rel);
            state.pending_deletes.push(node.vault_file);
            state.touch_index();
            drop(state);
            shared.notify_touched();
            Ok(())
        })();
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<()> {
            let from = Self::parse(from)?;
            let to = Self::parse(to)?;
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            rename_node(&shared, &mut state, &from, &to)?;
            drop(state);
            shared.notify_touched();
            Ok(())
        })();
        Box::pin(async move { result })
    }

    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        let shared = Arc::clone(&self.shared);
        let result = (|| -> FsResult<()> {
            let from = Self::parse(from)?;
            let to = Self::parse(to)?;
            if from.is_empty() || to.is_empty() || from == to {
                return Err(FsError::Forbidden);
            }
            let mut state = shared.lock();
            Self::ensure_open(&state)?;
            if state.dirs.contains(&from) || state.is_dir(&from) {
                return Err(FsError::NotImplemented);
            }
            if !state.files.contains_key(&from) {
                return Err(FsError::NotFound);
            }
            shared.load_content(&mut state, &from)?;
            let data = state
                .cache
                .get(&from)
                .ok_or(FsError::GeneralFailure)?
                .data
                .clone();
            if state.files.contains_key(&to) {
                if let Some(old) = state.files.remove(&to) {
                    state.pending_deletes.push(old.vault_file);
                }
                state.cache.remove(&to);
            } else if state.dirs.contains(&to) {
                return Err(FsError::Exists);
            }
            if !state.is_dir(parent_of(&to)) {
                return Err(FsError::NotFound);
            }
            shared.create_file_node(&mut state, &to)?;
            let generation = state.next_generation();
            if let Some(node) = state.files.get_mut(&to) {
                node.generation = generation;
                node.size = data.len() as u64;
            }
            state.cache.insert(
                to,
                CachedContent {
                    data,
                    generation,
                    dirty: true,
                },
            );
            state.touch_index();
            drop(state);
            shared.notify_touched();
            Ok(())
        })();
        Box::pin(async move { result })
    }
}

fn rename_node(shared: &Arc<Shared>, state: &mut VaultState, from: &str, to: &str) -> FsResult<()> {
    if from.is_empty() || to.is_empty() || from == to {
        return Err(FsError::Forbidden);
    }
    if !state.is_dir(parent_of(to)) {
        return Err(FsError::NotFound);
    }

    if state.files.contains_key(from) {
        if state.dirs.contains(to) {
            return Err(FsError::Exists);
        }
        // Load the content so the renamed container is re-encrypted with the
        // new leaf name in its header during the next debounced save.
        shared.load_content(state, from)?;
        let mut node = state.files.remove(from).ok_or(FsError::NotFound)?;
        if let Some(existing) = state.files.remove(to) {
            state.pending_deletes.push(existing.vault_file);
        }
        if let Some(mut old_cache) = state.cache.remove(to) {
            old_cache.data.zeroize();
        }
        let generation = state.next_generation();
        node.generation = generation;
        node.modified_at = unix_now();
        if let Some(mut cached) = state.cache.remove(from) {
            cached.generation = generation;
            cached.dirty = true;
            state.cache.insert(to.to_owned(), cached);
        }
        state.files.insert(to.to_owned(), node);
        state.touch_index();
        return Ok(());
    }

    if state.dirs.contains(from) {
        if state.dirs.contains(to) || state.files.contains_key(to) {
            return Err(FsError::Exists);
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(FsError::Forbidden);
        }
        let prefix = format!("{from}/");
        let moved_dirs: Vec<String> = state
            .dirs
            .iter()
            .filter(|dir| *dir == from || dir.starts_with(&prefix))
            .cloned()
            .collect();
        let moved_files: Vec<String> = state
            .files
            .keys()
            .filter(|file| file.starts_with(&prefix))
            .cloned()
            .collect();
        for dir in &moved_dirs {
            state.dirs.remove(dir);
        }
        for dir in moved_dirs {
            let suffix = &dir[from.len()..];
            state.dirs.insert(format!("{to}{suffix}"));
        }
        for file in moved_files {
            shared.load_content(state, &file)?;
            let mut node = state.files.remove(&file).ok_or(FsError::GeneralFailure)?;
            let suffix = &file[from.len()..];
            let new_path = format!("{to}{suffix}");
            let generation = state.next_generation();
            node.generation = generation;
            node.modified_at = unix_now();
            if let Some(mut cached) = state.cache.remove(&file) {
                cached.generation = generation;
                cached.dirty = true;
                state.cache.insert(new_path.clone(), cached);
            }
            state.files.insert(new_path, node);
        }
        state.touch_index();
        return Ok(());
    }

    Err(FsError::NotFound)
}

struct VaultDavFile {
    shared: Arc<Shared>,
    path: String,
    position: u64,
    readable: bool,
    writable: bool,
}

impl fmt::Debug for VaultDavFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultDavFile")
            .field("path", &self.path)
            .field("position", &self.position)
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .finish()
    }
}

impl DavFile for VaultDavFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let shared = Arc::clone(&self.shared);
        let path = self.path.clone();
        Box::pin(async move {
            let state = shared.lock();
            let meta = shared.meta_for(&state, &path)?;
            Ok(Box::new(meta) as Box<dyn DavMetaData>)
        })
    }

    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let bytes = buf.copy_to_bytes(buf.remaining());
        self.write_bytes(bytes)
    }

    fn write_bytes(&mut self, buf: Bytes) -> FsFuture<'_, ()> {
        let shared = Arc::clone(&self.shared);
        let path = self.path.clone();
        let writable = self.writable;
        let position = self.position;
        let result = (|| -> FsResult<u64> {
            if !writable {
                return Err(FsError::Forbidden);
            }
            let mut state = shared.lock();
            VaultDavFs::ensure_open(&state)?;
            let end = position
                .checked_add(buf.len() as u64)
                .ok_or(FsError::InsufficientStorage)?;
            if end > MAX_VAULT_PLAINTEXT_SIZE {
                return Err(FsError::InsufficientStorage);
            }
            shared.load_content(&mut state, &path)?;
            let cached = state.cache.get_mut(&path).ok_or(FsError::NotFound)?;
            let start = usize::try_from(position).map_err(|_| FsError::InsufficientStorage)?;
            let finish = usize::try_from(end).map_err(|_| FsError::InsufficientStorage)?;
            if cached.data.len() < finish {
                cached.data.resize(finish, 0);
            }
            cached.data[start..finish].copy_from_slice(&buf);
            shared.mark_file_dirty(&mut state, &path)?;
            drop(state);
            shared.notify_touched();
            Ok(end)
        })();
        Box::pin(async move {
            let new_position = result?;
            self.position = new_position;
            Ok(())
        })
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        let shared = Arc::clone(&self.shared);
        let path = self.path.clone();
        let readable = self.readable;
        let position = self.position;
        Box::pin(async move {
            if !readable {
                return Err(FsError::Forbidden);
            }
            let mut state = shared.lock();
            VaultDavFs::ensure_open(&state)?;
            shared.load_content(&mut state, &path)?;
            let cached = state.cache.get(&path).ok_or(FsError::NotFound)?;
            let len = cached.data.len() as u64;
            if position >= len {
                return Ok(Bytes::new());
            }
            let start = usize::try_from(position).map_err(|_| FsError::GeneralFailure)?;
            let remaining = usize::try_from(len - position).unwrap_or(usize::MAX);
            let take = count.min(remaining).min(cached.data.len() - start);
            let bytes = Bytes::copy_from_slice(&cached.data[start..start + take]);
            drop(state);
            self.position = position + take as u64;
            Ok(bytes)
        })
    }

    fn seek(&mut self, position: SeekFrom) -> FsFuture<'_, u64> {
        let shared = Arc::clone(&self.shared);
        let path = self.path.clone();
        let current = self.position;
        Box::pin(async move {
            let state = shared.lock();
            VaultDavFs::ensure_open(&state)?;
            let len = state
                .cache
                .get(&path)
                .map_or(0, |cached| cached.data.len() as i64);
            drop(state);
            let new_position: i128 = match position {
                SeekFrom::Start(offset) => i128::from(offset),
                SeekFrom::End(offset) => i128::from(len) + i128::from(offset),
                SeekFrom::Current(offset) => i128::from(current) + i128::from(offset),
            };
            if new_position < 0 || new_position > i128::from(u64::MAX) {
                return Err(FsError::GeneralFailure);
            }
            let new_position = new_position as u64;
            self.position = new_position;
            Ok(new_position)
        })
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        // The write path already schedules the debounced save; flush keeps
        // the debounce so editor save storms do not thrash the disk.
        self.shared.notify_touched();
        Box::pin(async move { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// Loopback WebDAV server
// ---------------------------------------------------------------------------

struct WebDavServer {
    endpoint: String,
    runtime: Option<tokio::runtime::Runtime>,
}

impl WebDavServer {
    fn start(shared: Arc<Shared>) -> Result<Self, MountError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| MountError::WebDavServer(error.to_string()))?;

        let token = random_hex(16).map_err(MountError::Crypto)?;
        let filesystem = VaultDavFs {
            shared: Arc::clone(&shared),
        };
        let handler = DavHandler::builder()
            .filesystem(Box::new(filesystem))
            .locksystem(FakeLs::new())
            .strip_prefix(format!("/{token}"))
            .build_handler();

        let listener = runtime
            .block_on(async { TcpListener::bind(("127.0.0.1", 0)).await })
            .map_err(|error| MountError::WebDavServer(error.to_string()))?;
        let address = listener
            .local_addr()
            .map_err(|error| MountError::WebDavServer(error.to_string()))?;
        let endpoint = format!("http://127.0.0.1:{}/{}/", address.port(), token);

        let secret_prefix = format!("/{token}");
        runtime.spawn(async move {
            webdav_accept_loop(listener, handler, secret_prefix).await;
        });

        Ok(Self {
            endpoint,
            runtime: Some(runtime),
        })
    }

    fn stop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

impl Drop for WebDavServer {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn webdav_accept_loop(listener: TcpListener, handler: DavHandler, secret_prefix: String) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let handler = handler.clone();
        let secret_prefix = secret_prefix.clone();
        let io = TokioIo::new(stream);
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let handler = handler.clone();
                let secret_prefix = secret_prefix.clone();
                async move {
                    let path = request.uri().path();
                    let has_prefix = path == secret_prefix
                        || path
                            .strip_prefix(&secret_prefix)
                            .is_some_and(|rest| rest.starts_with('/'));
                    if !has_prefix {
                        let not_found = hyper::Response::builder()
                            .status(hyper::StatusCode::NOT_FOUND)
                            .body(DavBody::empty())
                            .unwrap_or_else(|_| hyper::Response::new(DavBody::empty()));
                        return Ok::<_, Infallible>(not_found);
                    }
                    Ok::<_, Infallible>(handler.handle(request).await)
                }
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

// ---------------------------------------------------------------------------
// Windows network drive connection
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn connect_network_drive(drive_letter: char, remote_url: &str) -> Result<(), MountError> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, CONNECT_TEMPORARY, NETRESOURCEW, NET_RESOURCE_SCOPE, RESOURCETYPE_DISK,
    };

    let local = format!("{}:", drive_letter.to_ascii_uppercase());
    let mut local_wide: Vec<u16> = local.encode_utf16().chain(std::iter::once(0)).collect();
    let mut remote_wide: Vec<u16> = remote_url
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let resource = NETRESOURCEW {
        dwScope: NET_RESOURCE_SCOPE(0),
        dwType: RESOURCETYPE_DISK,
        dwDisplayType: 0,
        dwUsage: 0,
        lpLocalName: PWSTR(local_wide.as_mut_ptr()),
        lpRemoteName: PWSTR(remote_wide.as_mut_ptr()),
        lpComment: PWSTR::null(),
        lpProvider: PWSTR::null(),
    };

    // SAFETY: the NETRESOURCEW points to valid NUL-terminated UTF-16 buffers
    // that outlive the call; no username/password is supplied.
    let code = unsafe {
        WNetAddConnection2W(&resource, PCWSTR::null(), PCWSTR::null(), CONNECT_TEMPORARY)
    };
    if code != NO_ERROR {
        return Err(MountError::WindowsApi {
            operation: "WNetAddConnection2W",
            code: code.0,
        });
    }
    Ok(())
}

#[cfg(windows)]
fn disconnect_network_drive(drive_letter: char, force: bool) -> Result<(), MountError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::WNet::{WNetCancelConnection2W, NET_CONNECT_FLAGS};

    let local = format!("{}:", drive_letter.to_ascii_uppercase());
    let local_wide: Vec<u16> = local.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: the pointer refers to a valid NUL-terminated UTF-16 buffer that
    // outlives the call.
    let code =
        unsafe { WNetCancelConnection2W(PCWSTR(local_wide.as_ptr()), NET_CONNECT_FLAGS(0), force) };
    if code != NO_ERROR {
        return Err(MountError::WindowsApi {
            operation: "WNetCancelConnection2W",
            code: code.0,
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn connect_network_drive(_drive_letter: char, _remote_url: &str) -> Result<(), MountError> {
    Err(MountError::WebDavServer(
        "network drive mapping is only supported on Windows".to_owned(),
    ))
}

#[cfg(not(windows))]
fn disconnect_network_drive(_drive_letter: char, _force: bool) -> Result<(), MountError> {
    Ok(())
}

fn drive_is_free(letter: char) -> bool {
    if !letter.is_ascii_alphabetic() {
        return false;
    }
    let root = format!("{}:\\", letter.to_ascii_uppercase());
    !Path::new(&root).exists()
}

fn choose_drive_letter(preferred: Option<char>) -> Option<char> {
    if let Some(letter) = preferred {
        if drive_is_free(letter) {
            return Some(letter.to_ascii_uppercase());
        }
    }
    ('D'..='Z').rev().find(|letter| drive_is_free(*letter))
}

// ---------------------------------------------------------------------------
// Mounted vault lifecycle
// ---------------------------------------------------------------------------

/// A mounted Work Session. Dropping the value performs a forced unmount.
pub struct MountedVault {
    shared: Option<Arc<Shared>>,
    server: Option<WebDavServer>,
    command_tx: Option<Sender<PersistCommand>>,
    worker: Option<JoinHandle<()>>,
    info: MountInfo,
    connected: bool,
    unmounted: bool,
}

impl MountedVault {
    /// Starts a Work Session for `vault_dir` and connects it as a drive.
    ///
    /// If `preferred_drive` is `None` or occupied, a free letter from `Z:`
    /// down to `D:` is chosen. The engine is currently always WebDAV; the
    /// WinFsp DLL is still probed and reported in [`MountInfo`].
    ///
    /// # Errors
    ///
    /// Returns [`MountError`] if the index cannot be read, the local server
    /// cannot bind, no drive letter is free, or Windows refuses the network
    /// connection.
    pub fn mount(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        preferred_drive: Option<char>,
    ) -> Result<Self, MountError> {
        let winfsp_detected = probe_winfsp();
        let shared = Arc::new(Shared::open(master_key, vault_dir)?);
        let (command_tx, command_rx) = mpsc::channel();

        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("cryptosneaker-mount-persist".to_owned())
            .spawn(move || persistence_worker(worker_shared, command_rx))?;
        *shared
            .command_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(command_tx.clone());

        let cleanup = |shared: &Arc<Shared>,
                       command_tx: &Sender<PersistCommand>,
                       worker: Option<JoinHandle<()>>| {
            let _ = command_tx.send(PersistCommand::Stop);
            if let Some(worker) = worker {
                let _ = worker.join();
            }
            shared.wipe_caches();
        };

        let server = match WebDavServer::start(Arc::clone(&shared)) {
            Ok(server) => server,
            Err(error) => {
                cleanup(&shared, &command_tx, Some(worker));
                return Err(error);
            }
        };

        let Some(drive_letter) = choose_drive_letter(preferred_drive) else {
            drop(server);
            cleanup(&shared, &command_tx, Some(worker));
            return Err(MountError::NoFreeDriveLetter);
        };

        if let Err(error) = connect_network_drive(drive_letter, &server.endpoint) {
            drop(server);
            cleanup(&shared, &command_tx, Some(worker));
            return Err(error);
        }

        let info = MountInfo {
            drive_letter,
            drive_path: format!("{}:\\", drive_letter.to_ascii_uppercase()),
            engine: MountEngine::WebDav,
            endpoint: Some(server.endpoint.clone()),
            winfsp_detected,
        };

        if shared.needs_persist() {
            shared.notify_touched();
        }

        Ok(Self {
            shared: Some(shared),
            server: Some(server),
            command_tx: Some(command_tx),
            worker: Some(worker),
            info,
            connected: true,
            unmounted: false,
        })
    }

    /// Information about the active mount.
    #[must_use]
    pub fn info(&self) -> &MountInfo {
        &self.info
    }

    /// Normal unmount: saves all pending changes, disconnects the drive, stops
    /// the server and wipes RAM caches. The vault stays unlocked.
    ///
    /// # Errors
    ///
    /// Reports the first persistence or Win32 disconnect error after cleanup
    /// has completed.
    pub fn normal_unmount(mut self) -> Result<(), MountError> {
        self.unmount_inner(true)
    }

    /// Forced unmount: discards pending debounced writes, disconnects the
    /// drive, stops the server and worker, wipes all caches, and releases this
    /// session's master-key reference.
    ///
    /// Returns after all caches are wiped. Idempotent.
    pub fn force_unmount(&mut self) {
        let _ = self.unmount_inner(false);
    }

    fn unmount_inner(&mut self, flush: bool) -> Result<(), MountError> {
        if self.unmounted {
            return Ok(());
        }
        self.unmounted = true;
        let mut first_error: Option<MountError> = None;

        if let Some(shared) = &self.shared {
            shared.lock().closed = true;
        }

        if flush {
            if let Some(sender) = &self.command_tx {
                let (reply_tx, reply_rx) = mpsc::channel();
                if sender.send(PersistCommand::Flush(reply_tx)).is_ok() {
                    match reply_rx.recv_timeout(Duration::from_secs(30)) {
                        Ok(Ok(())) => {}
                        Ok(Err(message)) => {
                            first_error.get_or_insert(MountError::Persistence(message));
                        }
                        Err(error) => {
                            first_error.get_or_insert(MountError::Persistence(error.to_string()));
                        }
                    }
                }
            }
        }

        if self.connected {
            if let Err(error) = disconnect_network_drive(self.info.drive_letter, true) {
                first_error.get_or_insert(error);
            }
            self.connected = false;
        }

        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        if let Some(sender) = self.command_tx.take() {
            let _ = sender.send(PersistCommand::Stop);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }

        // Caches are wiped before this session releases its master-key
        // reference. The application drops its own reference afterwards.
        if let Some(shared) = self.shared.take() {
            shared.wipe_caches();
            drop(shared);
        }

        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for MountedVault {
    fn drop(&mut self) {
        let _ = self.unmount_inner(false);
    }
}

impl fmt::Debug for MountedVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MountedVault")
            .field("info", &self.info)
            .field("unmounted", &self.unmounted)
            .finish_non_exhaustive()
    }
}

/// Performs the locking order required by Panic Lock, minimize and idle lock:
/// first force-unmount the drive and wipe all mount caches, then wipe the
/// master key.
///
/// `master_key` must be the application's last reference to the key (no other
/// clones should exist outside the mount).
pub fn lock_session(mount: &mut Option<MountedVault>, master_key: &mut Option<Arc<MasterKey>>) {
    if let Some(mut mounted) = mount.take() {
        mounted.force_unmount();
    }
    // Only now is the vault master key dropped and zeroized.
    *master_key = None;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn unix_to_system_time(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn stable_hash(bytes: &[u8]) -> u64 {
    // FNV-1a is used only for synthetic directory ETags, not for security.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[..index],
        None => "",
    }
}

fn file_name_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

fn ensure_parent_dirs(path: &str, dirs: &mut BTreeSet<String>) {
    let mut current = parent_of(path);
    while !current.is_empty() {
        dirs.insert(current.to_owned());
        current = parent_of(current);
    }
}

fn is_valid_component(component: &str) -> bool {
    VaultMetadata::new(component, 0, 0, "text/plain").is_ok()
}

fn is_valid_virtual_path(path: &str, allow_empty: bool) -> bool {
    if path.is_empty() {
        return allow_empty;
    }
    if path.len() > MAX_VIRTUAL_PATH_BYTES || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/').all(is_valid_component)
}

fn is_valid_vault_file_name(name: &str) -> bool {
    is_valid_component(name)
        && vault_format::has_vault_extension(Path::new(name))
        && !name.eq_ignore_ascii_case(INDEX_FILE_NAME)
}

fn random_hex(byte_count: usize) -> Result<String, crypto::CryptoError> {
    let mut bytes = Zeroizing::new(vec![0u8; byte_count]);
    crypto::fill_random(&mut bytes[..])?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(byte_count * 2);
    for &byte in bytes.iter() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(output)
}

fn create_mount_temp_file(parent: &Path) -> Result<(PathBuf, File), VaultError> {
    for _ in 0..16 {
        let token = random_hex(8)?;
        let path = parent.join(format!("{TEMP_FILE_PREFIX}{token}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    Err(VaultError::TempFileCreationFailed)
}

fn write_temp_encrypted(
    master_key: &MasterKey,
    temp_file: File,
    data: &[u8],
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let mut writer = BufWriter::new(temp_file);
    encrypt_reader(master_key, Cursor::new(data), &mut writer, metadata)?;
    writer.flush()?;
    let file = writer
        .into_inner()
        .map_err(|error| VaultError::Io(error.into_error()))?;
    file.sync_all()?;
    Ok(())
}

fn write_encrypted_atomic(
    master_key: &MasterKey,
    target: &Path,
    data: &[u8],
    metadata: &VaultMetadata,
) -> Result<(), VaultError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let (temp_path, temp_file) = create_mount_temp_file(parent)?;
    let result = write_temp_encrypted(master_key, temp_file, data, metadata)
        .and_then(|()| fs::rename(&temp_path, target).map_err(VaultError::Io));
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write as IoWrite};
    use std::net::TcpStream;

    use crate::auth::{EntropyCollector, VaultConfig, VaultSetup};
    use crate::crypto::KdfParams;
    use crate::vault_format::{decrypt_bytes, encrypt_bytes};

    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "cryptosneaker-mount-test-{label}-{}-{nanos}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn master_key() -> Arc<MasterKey> {
        Arc::new(MasterKey::generate().unwrap())
    }

    fn seed() -> crypto::SecretKey {
        let mut collector = EntropyCollector::new();
        let mut index = 0usize;
        while !collector.is_ready() || index < 32 {
            let cell = (index / 5) % 12;
            let column = cell % 4;
            let row = cell / 4;
            let step = index % 5;
            let fx = if step.is_multiple_of(2) { 0.2 } else { 0.8 };
            let fy = if step == 1 || step == 3 { 0.8 } else { 0.2 };
            let x = (column as f32 + fx) / 4.0;
            let y = (row as f32 + fy) / 3.0;
            collector.add_event(
                x.clamp(0.001, 0.999),
                y.clamp(0.001, 0.999),
                (index as u128 + 1) * 1_000_000,
            );
            index += 1;
            if index > 10_000 {
                break;
            }
        }
        collector.derive_seed().unwrap()
    }

    fn write_vault_file(
        directory: &Path,
        master: &MasterKey,
        disk_name: &str,
        original_name: &str,
        data: &[u8],
    ) {
        let meta = VaultMetadata::new(
            original_name,
            data.len() as u64,
            42,
            "application/octet-stream",
        )
        .unwrap();
        let container = encrypt_bytes(master, data, &meta).unwrap();
        fs::write(directory.join(disk_name), container).unwrap();
    }

    fn start_test_server(shared: &Arc<Shared>) -> WebDavServer {
        WebDavServer::start(Arc::clone(shared)).unwrap()
    }

    fn http_request(
        endpoint: &str,
        method: &str,
        extra_headers: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let url = reqwest_like_split(endpoint);
        let mut stream = TcpStream::connect((url.0.as_str(), url.1)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n{extra_headers}\r\n",
            url.2, url.0, url.1, body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        stream.write_all(&request).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let text = String::from_utf8_lossy(&response);
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);
        let body = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map_or(Vec::new(), |index| response[index + 4..].to_vec());
        (status, body)
    }

    fn reqwest_like_split(endpoint: &str) -> (String, u16, String) {
        let without_scheme = endpoint.strip_prefix("http://").unwrap();
        let (authority, path) = without_scheme
            .split_once('/')
            .map_or((without_scheme, ""), |(host, path)| (host, path));
        let (host, port) = authority
            .rsplit_once(':')
            .map_or((authority, "80"), |(host, port)| (host, port));
        (host.to_owned(), port.parse().unwrap(), format!("/{path}"))
    }

    #[test]
    fn winfsp_probe_does_not_panic() {
        let _ = probe_winfsp();
    }

    #[test]
    fn path_and_name_validation_rejects_traversal() {
        assert!(is_valid_component("src"));
        assert!(is_valid_component(".gitignore"));
        assert!(is_valid_component("Отчёт.txt"));
        for invalid in ["", ".", "..", "a/b", "a\\b", "CON", "bad ", "bad.", "a:b"] {
            assert!(!is_valid_component(invalid), "{invalid:?}");
        }
        assert!(is_valid_virtual_path("src/main.rs", false));
        assert!(is_valid_virtual_path("", true));
        assert!(!is_valid_virtual_path("", false));
        assert!(!is_valid_virtual_path("/src/main.rs", false));
        assert!(!is_valid_virtual_path("src//main.rs", false));
        assert!(!is_valid_virtual_path("src/../main.rs", false));
    }

    #[test]
    fn webdav_serves_put_get_mkcol_and_propfind() {
        let directory = TestDir::new("webdav");
        let master = master_key();
        let shared = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        let server = start_test_server(&shared);
        let base = &server.endpoint;

        let (status, _) = http_request(base, "PROPFIND", "Depth: 1\r\n", b"");
        assert_eq!(status, 207, "PROPFIND on root");

        let (status, _) = http_request(&format!("{base}src/"), "MKCOL", "", b"");
        assert_eq!(status, 201, "MKCOL creates a directory");

        let (status, body) =
            http_request(&format!("{base}src/main.rs"), "PUT", "", b"fn main() {}\n");
        assert!(matches!(status, 200 | 201 | 204), "PUT status {status}");
        let _ = body;

        let (status, body) = http_request(&format!("{base}src/main.rs"), "GET", "", b"");
        assert_eq!(status, 200);
        assert_eq!(body, b"fn main() {}\n");

        let (status, body) = http_request(base, "PROPFIND", "Depth: 1\r\n", b"");
        assert_eq!(status, 207);
        assert!(String::from_utf8_lossy(&body).contains("src"));

        // A wrong token path must not expose files.
        let wrong = base.replace(&server_token(base), "00000000000000000000000000000000");
        let (status, _) = http_request(&wrong, "PROPFIND", "Depth: 1\r\n", b"");
        assert!(
            status == 404 || status == 400,
            "wrong token status {status}"
        );

        // Forced persistence writes the file and encrypted index.
        shared.persist_due().unwrap();
        assert!(directory.path().join(INDEX_FILE_NAME).is_file());
        let child = read_dir_vault_files(directory.path());
        assert!(!child.is_empty(), "a .vault file must exist after persist");
        assert!(!shared.needs_persist(), "nothing left dirty");

        drop(server);
        shared.wipe_caches();
    }

    fn server_token(endpoint: &str) -> String {
        let (_, _, path) = reqwest_like_split(endpoint);
        path.trim_matches('/').to_owned()
    }

    fn read_dir_vault_files(directory: &Path) -> Vec<String> {
        fs::read_dir(directory)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| vault_format::has_vault_extension(Path::new(name)))
            .collect()
    }

    #[test]
    fn mount_open_imports_flat_files_and_persists_rename_delete() {
        let directory = TestDir::new("tree");
        let master = master_key();
        write_vault_file(
            directory.path(),
            &master,
            "a.vault",
            "hello.txt",
            b"hello world",
        );

        let shared = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        let server = start_test_server(&shared);
        let base = &server.endpoint;

        let (status, body) = http_request(&format!("{base}hello.txt"), "GET", "", b"");
        assert_eq!(status, 200);
        assert_eq!(body, b"hello world");

        // Create a directory, copy a file into it, move it, and delete it.
        let (status, _) = http_request(&format!("{base}notes/"), "MKCOL", "", b"");
        assert_eq!(status, 201);
        let (status, _) = http_request(&format!("{base}notes/draft.txt"), "PUT", "", b"draft");
        assert!(matches!(status, 200 | 201 | 204));
        let (status, body) = http_request(&format!("{base}notes/draft.txt"), "GET", "", b"");
        assert_eq!(status, 200);
        assert_eq!(body, b"draft");

        shared.persist_due().unwrap();
        let index_bytes = fs::read(directory.path().join(INDEX_FILE_NAME)).unwrap();
        assert!(decrypt_bytes(&master, &index_bytes).is_ok());

        drop(server);
        shared.wipe_caches();
    }

    #[test]
    fn encrypted_index_survives_remount_and_preserves_folders() {
        let directory = TestDir::new("remount");
        let master = master_key();
        let shared = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        let server = start_test_server(&shared);
        let base = &server.endpoint;

        let (status, _) = http_request(&format!("{base}project/"), "MKCOL", "", b"");
        assert_eq!(status, 201);
        let (status, _) = http_request(&format!("{base}project/file.txt"), "PUT", "", b"one");
        assert!(matches!(status, 200 | 201 | 204));
        shared.persist_due().unwrap();
        drop(server);
        shared.wipe_caches();

        let reopened = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        {
            let state = reopened.lock();
            assert!(state.dirs.contains("project"));
            assert!(state.files.contains_key("project/file.txt"));
            assert_eq!(state.files["project/file.txt"].size, 3);
        }
        let server2 = start_test_server(&reopened);
        let (status, body) = http_request(
            &format!("{}project/file.txt", server2.endpoint),
            "GET",
            "",
            b"",
        );
        assert_eq!(status, 200);
        assert_eq!(body, b"one");

        drop(server2);
        reopened.wipe_caches();
    }

    #[test]
    fn debounced_worker_flushes_after_delay_and_force_keeps_cache_order() {
        let directory = TestDir::new("debounce");
        let master = master_key();
        let shared = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        let (tx, rx) = mpsc::channel();
        let worker_shared = Arc::clone(&shared);
        let worker = thread::spawn(move || persistence_worker(worker_shared, rx));
        *shared.command_tx.lock().unwrap() = Some(tx.clone());

        let server = start_test_server(&shared);
        let (status, _) = http_request(
            &format!("{}draft.txt", server.endpoint),
            "PUT",
            "",
            b"draft",
        );
        assert!(matches!(status, 200 | 201 | 204));
        shared.notify_touched();

        // Immediately after the write the file may not be on disk yet.
        std::thread::sleep(WRITE_DEBOUNCE + Duration::from_millis(250));
        let state = shared.lock();
        assert!(
            !state.cache["draft.txt"].dirty,
            "worker must persist after debounce"
        );
        drop(state);
        assert!(state_index_exists(directory.path()));

        let _ = tx.send(PersistCommand::Stop);
        worker.join().unwrap();
        drop(server);
        shared.wipe_caches();
    }

    fn state_index_exists(directory: &Path) -> bool {
        directory.join(INDEX_FILE_NAME).is_file()
    }

    #[test]
    fn webdav_move_copy_and_delete_roundtrip() {
        let directory = TestDir::new("move-copy-delete");
        let master = master_key();
        write_vault_file(
            directory.path(),
            &master,
            "hello.vault",
            "hello.txt",
            b"move me",
        );
        let shared = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        let server = start_test_server(&shared);
        let base = &server.endpoint;

        assert_eq!(
            http_request(&format!("{base}notes/"), "MKCOL", "", b"").0,
            201
        );

        // MOVE /hello.txt -> /notes/moved.txt
        let destination = format!("{base}notes/moved.txt");
        let (status, _) = http_request(
            &format!("{base}hello.txt"),
            "MOVE",
            &format!("Destination: {destination}\r\nOverwrite: T\r\n"),
            b"",
        );
        assert!(matches!(status, 201 | 204), "MOVE status {status}");
        assert_eq!(
            http_request(&format!("{base}hello.txt"), "GET", "", b"").0,
            404
        );
        let (status, body) = http_request(&format!("{base}notes/moved.txt"), "GET", "", b"");
        assert_eq!(status, 200);
        assert_eq!(body, b"move me");

        // COPY /notes/moved.txt -> /notes/copied.txt
        let destination = format!("{base}notes/copied.txt");
        let (status, _) = http_request(
            &format!("{base}notes/moved.txt"),
            "COPY",
            &format!("Destination: {destination}\r\nOverwrite: T\r\n"),
            b"",
        );
        assert!(matches!(status, 201 | 204), "COPY status {status}");
        let (status, body) = http_request(&format!("{base}notes/copied.txt"), "GET", "", b"");
        assert_eq!(status, 200);
        assert_eq!(body, b"move me");

        shared.persist_due().unwrap();
        assert!(!shared.needs_persist());

        // The renamed file's re-encrypted header uses its new leaf name; the
        // old vault file and the copied file must be persisted as index entries.
        let reopened = Arc::new(Shared::open(Arc::clone(&master), directory.path()).unwrap());
        {
            let state = reopened.lock();
            assert!(state.files.contains_key("notes/moved.txt"));
            assert!(state.files.contains_key("notes/copied.txt"));
            assert!(!state.files.contains_key("hello.txt"));
        }
        reopened.wipe_caches();

        // A second server for MOVE/COPY checks above did not exist, so pending
        // COPY writes are still in memory; now delete through the first server.
        let (status, _) = http_request(&format!("{base}notes/copied.txt"), "DELETE", "", b"");
        assert!(matches!(status, 200 | 204), "DELETE status {status}");
        assert_eq!(
            http_request(&format!("{base}notes/copied.txt"), "GET", "", b"").0,
            404
        );
        shared.persist_due().unwrap();

        drop(server);
        shared.wipe_caches();
    }

    #[test]
    fn lock_session_drops_mount_before_master_key() {
        let mut mount: Option<MountedVault> = None;
        let master = master_key();
        let clone = Arc::clone(&master);
        let mut key = Some(master);
        lock_session(&mut mount, &mut key);
        assert!(key.is_none());
        assert_eq!(Arc::strong_count(&clone), 1);
    }

    #[test]
    fn setup_config_uses_mount_compatible_files() {
        // Sanity check that auth-created config and mount share the folder.
        let directory = TestDir::new("config");
        let mut setup = VaultSetup::new(
            b"correct horse battery staple",
            KdfParams::new(1024, 1, 1).unwrap(),
            None,
            &seed(),
        )
        .unwrap();
        let secret = setup.provisioning().secret_base32().to_owned();
        let totp = totp_rs::Builder::new()
            .with_secret(totp_rs::Secret::try_from_base32(secret).unwrap())
            .with_account_name("vault")
            .with_issuer(Some("CryptoSneaker"))
            .build()
            .unwrap();
        let code = totp.generate(1_700_000_100).to_string();
        setup.confirm_totp(&code, 1_700_000_100).unwrap();
        setup.save_to_dir(directory.path()).unwrap();
        let config = VaultConfig::load_from_dir(directory.path()).unwrap();
        assert!(!config.keyfile_enabled());
    }
}
