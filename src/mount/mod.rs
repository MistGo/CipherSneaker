//! Work Session Mount Drive, rebuilt from scratch on the block `.vault`
//! format.
//!
//! The core [`VaultFs`] is platform-independent and fully testable: it exposes
//! a small in-memory filesystem tree backed by encrypted `.vault` containers,
//! lazy range reads and debounced writes. The Windows-only [`winfsp`] adapter
//! maps this tree onto a native WinFsp drive using the WinFsp user-mode API.
//!
//! Security model:
//! * the vault directory lock prevents two processes from mounting the same
//!   vault at once;
//! * dirty files live only in page-locked (or zeroizing fallback) memory buffers and are persisted
//!   atomically (temporary file + `sync_all` + rename);
//! * normal unmount flushes pending writes before the drive disappears;
//! * locking stops I/O, attempts a synchronous final flush, and always releases
//!   the drive, pending buffers, master key and directory lock before returning;
//!   a failed flush reports how many pending files were discarded;
//! * panic lock stops I/O and discards pending writes before dropping the key.

use crate::storage::transactions as transaction;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::crypto::{self, MasterKey};
use crate::protected::ProtectedBuffer;
use crate::vault_format::{
    self, decrypt_file, encrypt_bytes_with_options, read_metadata_from_file, unix_timestamp_now,
    CipherSuite, EncryptOptions, RangeCache, VaultError, VaultMetadata,
};

/// Default debounce delay for dirty files.
pub const DEFAULT_FLUSH_DELAY: Duration = Duration::from_millis(300);
/// Lock file name inside the vault directory.
pub const MOUNT_LOCK_FILE: &str = ".ciphersneaker-mount.lock";
/// Root directory node id.
pub const ROOT_NODE_ID: NodeId = 1;

/// Logical node identifier. Stable across renames.
pub type NodeId = u64;

/// Errors produced by the mount core, lock, and WinFsp adapter.
#[derive(Debug)]
pub enum MountError {
    /// Underlying filesystem I/O error.
    Io(std::io::Error),
    /// Vault format or cryptographic error.
    Vault(VaultError),
    /// A path is syntactically invalid.
    InvalidPath,
    /// A path or node does not exist.
    NotFound,
    /// A file or directory with this path already exists.
    AlreadyExists,
    /// Expected a file but found a directory.
    IsDirectory,
    /// Expected a directory but found a file.
    NotDirectory,
    /// Directory is not empty.
    DirectoryNotEmpty,
    /// Entry has expired.
    Expired,
    /// Another process holds the vault mount lock.
    Locked,
    /// WinFsp runtime (`winfsp-x64.dll`) is not installed or not loadable.
    WinFspMissing,
    /// WinFsp API returned an error status.
    WinFsp(String),
    /// Operation is not supported by this filesystem.
    Unsupported,
    /// Invalid cipher suite or encryption configuration.
    InvalidOptions,
}

impl std::fmt::Display for MountError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Vault(error) => write!(formatter, "vault error: {error}"),
            Self::InvalidPath => formatter.write_str("invalid path"),
            Self::NotFound => formatter.write_str("not found"),
            Self::AlreadyExists => formatter.write_str("already exists"),
            Self::IsDirectory => formatter.write_str("is a directory"),
            Self::NotDirectory => formatter.write_str("is not a directory"),
            Self::DirectoryNotEmpty => formatter.write_str("directory is not empty"),
            Self::Expired => formatter.write_str("entry has expired"),
            Self::Locked => formatter.write_str("vault is already mounted by another process"),
            Self::WinFspMissing => formatter.write_str(
                "WinFsp is not installed (winfsp-x64.dll was not found); native Mount Drive requires WinFsp",
            ),
            Self::WinFsp(message) => write!(formatter, "WinFsp error: {message}"),
            Self::Unsupported => formatter.write_str("operation is not supported"),
            Self::InvalidOptions => formatter.write_str("invalid encryption options"),
        }
    }
}

impl std::error::Error for MountError {}

impl From<std::io::Error> for MountError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<crypto::CryptoError> for MountError {
    fn from(error: crypto::CryptoError) -> Self {
        Self::Vault(VaultError::Crypto(error))
    }
}

impl From<VaultError> for MountError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Expired => Self::Expired,
            VaultError::InvalidOriginalName(_)
            | VaultError::InvalidRelativePath(_)
            | VaultError::InvalidMimeType(_) => Self::InvalidPath,
            other => Self::Vault(other),
        }
    }
}

/// Public attributes of a mounted file or directory.
#[derive(Debug, Clone)]
pub struct NodeAttr {
    /// Stable node identifier.
    pub id: NodeId,
    /// Leaf name (empty for the volume root).
    pub name: String,
    /// Virtual relative path with `/` separators (empty for the root).
    pub relative_path: String,
    /// Directory flag.
    pub is_directory: bool,
    /// Plaintext size in bytes (0 for directories).
    pub size: u64,
    /// Creation time as Unix seconds.
    pub created_at: u64,
    /// MIME type.
    pub mime_type: String,
    /// Optional expiry timestamp (Unix seconds).
    pub expires_at: Option<u64>,
}

struct Node {
    id: NodeId,
    relative_path: String,
    is_directory: bool,
    metadata: VaultMetadata,
    disk_path: Option<PathBuf>,
    data: Option<ProtectedBuffer>,
    dirty: bool,
    dirty_since: Option<Instant>,
}

struct FsState {
    cache: RangeCache,
    nodes: BTreeMap<NodeId, Node>,
    index: HashMap<String, NodeId>,
    next_id: NodeId,
}

/// Native virtual filesystem backed by encrypted `.vault` containers.
pub struct VaultFs {
    read_only: bool,
    new_file_suite: CipherSuite,
    vault_dir: PathBuf,
    master_key: Arc<MasterKey>,
    state: Mutex<FsState>,
    flush_delay: Duration,
    last_error: Mutex<Option<String>>,
    recovery_pending: AtomicBool,
}

impl VaultFs {
    /// Loads the vault directory tree and opens the filesystem.
    ///
    /// Expired containers found while loading are deleted on a best-effort
    /// basis.
    ///
    /// # Errors
    ///
    /// Returns I/O, vault-format or path errors.
    pub fn open(master_key: Arc<MasterKey>, vault_dir: &Path) -> Result<Arc<Self>, MountError> {
        Self::open_with_delay(master_key, vault_dir, DEFAULT_FLUSH_DELAY)
    }

    /// Like [`VaultFs::open`], with an explicit write debounce delay.
    ///
    /// # Errors
    ///
    /// See [`VaultFs::open`].
    pub fn open_with_delay(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        flush_delay: Duration,
    ) -> Result<Arc<Self>, MountError> {
        Self::open_mode(master_key, vault_dir, flush_delay, false)
    }

    fn writable(&self) -> Result<(), MountError> {
        if self.read_only {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        Ok(())
    }

    fn open_mode(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        flush_delay: Duration,
        read_only: bool,
    ) -> Result<Arc<Self>, MountError> {
        Self::open_mode_with_suite(
            master_key,
            vault_dir,
            flush_delay,
            read_only,
            CipherSuite::default(),
        )
    }

    fn open_mode_with_suite(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        flush_delay: Duration,
        read_only: bool,
        new_file_suite: CipherSuite,
    ) -> Result<Arc<Self>, MountError> {
        if !read_only && crate::versions::pending(vault_dir)? {
            return Err(std::io::Error::other("Review interrupted saves before mounting.").into());
        }
        if read_only {
            if transaction::pending(vault_dir)? {
                return Err(MountError::InvalidOptions);
            }
        } else {
            transaction::recover(vault_dir, &master_key)?;
        }
        let now_unix = unix_timestamp_now()?;
        let mut hidden = Vec::new();
        let mut loaded: Vec<(String, VaultMetadata, PathBuf)> = Vec::new();
        {
            for entry in fs::read_dir(vault_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_file() || !vault_format::has_vault_extension(&path) {
                    continue;
                }
                let metadata = read_metadata_from_file(&master_key, &path)?;
                if metadata.is_expired(now_unix) {
                    if read_only && metadata.is_directory {
                        hidden.push(format!("{}/", metadata.relative_path_str().to_lowercase()));
                    }
                    if !read_only {
                        crate::versions::delete(&path)?;
                    }
                    continue;
                }
                let Ok(relative) = normalize_path(metadata.relative_path_str()) else {
                    continue;
                };
                if relative.is_empty() {
                    continue;
                }
                loaded.push((relative, metadata, path));
            }
        }
        loaded.retain(|(path, _, _)| {
            !hidden
                .iter()
                .any(|prefix| path.to_lowercase().starts_with(prefix))
        });
        loaded.sort_by(|left, right| left.0.cmp(&right.0));

        let mut state = FsState {
            cache: RangeCache::default(),
            nodes: BTreeMap::new(),
            index: HashMap::new(),
            next_id: 2,
        };
        let root_meta = VaultMetadata::directory("vault", now_unix)?;
        state.nodes.insert(
            ROOT_NODE_ID,
            Node {
                id: ROOT_NODE_ID,
                relative_path: String::new(),
                is_directory: true,
                metadata: root_meta,
                disk_path: None,
                data: None,
                dirty: false,
                dirty_since: None,
            },
        );
        state.index.insert(String::new(), ROOT_NODE_ID);

        for (relative, metadata, disk_path) in loaded {
            let key = path_key(&relative);
            if state.index.contains_key(&key) {
                return Err(MountError::AlreadyExists);
            }
            let id = state.next_id;
            state.next_id += 1;
            state.index.insert(key, id);
            state.nodes.insert(
                id,
                Node {
                    id,
                    relative_path: relative,
                    is_directory: metadata.is_directory,
                    metadata,
                    disk_path: Some(disk_path),
                    data: None,
                    dirty: false,
                    dirty_since: None,
                },
            );
        }
        let paths: Vec<(NodeId, String)> = state
            .nodes
            .values()
            .filter(|node| node.id != ROOT_NODE_ID)
            .map(|node| (node.id, node.relative_path.clone()))
            .collect();
        for (_, path) in paths {
            ensure_ancestors(&mut state, &path, now_unix);
        }
        // Drop stale synthetic entries? None are created yet.

        Ok(Arc::new(Self {
            vault_dir: vault_dir.to_path_buf(),
            master_key,
            state: Mutex::new(state),
            flush_delay,
            last_error: Mutex::new(None),
            read_only,
            new_file_suite,
            recovery_pending: AtomicBool::new(false),
        }))
    }

    /// Vault directory backing this filesystem.
    #[must_use]
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Last background flush error, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|slot| slot.clone())
    }

    fn set_last_error(&self, message: Option<String>) {
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = message;
        }
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, FsState>, MountError> {
        let state = self.state.lock().map_err(|_| MountError::Unsupported)?;
        if self.recovery_pending.load(Ordering::Acquire) {
            transaction::recover(&self.vault_dir, &self.master_key)?;
            self.recovery_pending.store(false, Ordering::Release);
        }
        Ok(state)
    }

    /// Returns the root node id.
    #[must_use]
    pub const fn root_id(&self) -> NodeId {
        ROOT_NODE_ID
    }

    /// Looks up a path and returns its node id.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::InvalidPath`] or [`MountError::NotFound`].
    pub fn lookup(&self, path: &str) -> Result<NodeId, MountError> {
        let normalized = normalize_path(path)?;
        let state = self.lock_state()?;
        state
            .index
            .get(&path_key(&normalized))
            .copied()
            .ok_or(MountError::NotFound)
    }

    /// Returns attributes for a node.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`] for missing/deleted nodes.
    pub fn attr(&self, node_id: NodeId) -> Result<NodeAttr, MountError> {
        let state = self.lock_state()?;
        let node = state.nodes.get(&node_id).ok_or(MountError::NotFound)?;
        Ok(node_attr(node))
    }

    /// Lists direct children of a directory (without `.` and `..`), sorted by
    /// name.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`] or [`MountError::NotDirectory`].
    pub fn list_dir(&self, node_id: NodeId) -> Result<Vec<NodeAttr>, MountError> {
        let state = self.lock_state()?;
        let node = state.nodes.get(&node_id).ok_or(MountError::NotFound)?;
        if !node.is_directory {
            return Err(MountError::NotDirectory);
        }
        let parent = node.relative_path.to_lowercase();
        let mut children: Vec<&Node> = state
            .nodes
            .values()
            .filter(|candidate| {
                candidate.id != node_id
                    && parent_of(&candidate.relative_path).to_lowercase() == parent
            })
            .collect();
        children.sort_by(|left, right| {
            let left_name = leaf_name(&left.relative_path);
            let right_name = leaf_name(&right.relative_path);
            right
                .is_directory
                .cmp(&left.is_directory)
                .then_with(|| left_name.to_lowercase().cmp(&right_name.to_lowercase()))
                .then_with(|| left_name.cmp(right_name))
        });
        Ok(children.into_iter().map(node_attr).collect())
    }

    /// Reads a plaintext range from a file. Reading past EOF returns the
    /// available bytes; reading at or after EOF returns an empty buffer.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`], [`MountError::IsDirectory`],
    /// [`MountError::Expired`], or decryption errors.
    pub fn read(
        &self,
        node_id: NodeId,
        offset: u64,
        length: usize,
    ) -> Result<ProtectedBuffer, MountError> {
        let mut state = self.lock_state()?;
        let node = state.nodes.get(&node_id).ok_or(MountError::NotFound)?;
        if node.is_directory {
            return Err(MountError::IsDirectory);
        }
        if node.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            return Err(MountError::Expired);
        }
        if let Some(data) = &node.data {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if start >= data.len() {
                return Ok(ProtectedBuffer::empty());
            }
            let end = start.saturating_add(length).min(data.len());
            return ProtectedBuffer::try_from_slice(&data[start..end])
                .map_err(|error| MountError::Io(std::io::Error::other(error)));
        }
        let Some(disk_path) = &node.disk_path else {
            return Ok(ProtectedBuffer::empty());
        };
        let disk_path = disk_path.clone();
        let (_, data) = state.cache.read(
            &self.master_key,
            &disk_path,
            offset,
            u64::try_from(length).unwrap_or(u64::MAX),
        )?;
        Ok(data)
    }

    /// Writes bytes to a file at `offset` (or at EOF when `append` is true).
    /// When `constrained` is true the write must not extend the file.
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`], [`MountError::IsDirectory`],
    /// [`MountError::Expired`], or decryption errors.
    pub fn write(
        &self,
        node_id: NodeId,
        offset: Option<u64>,
        bytes: &[u8],
        constrained: bool,
    ) -> Result<usize, MountError> {
        self.writable()?;
        let mut state = self.lock_state()?;
        state.cache.clear();
        let master_key = Arc::clone(&self.master_key);
        let node = state.nodes.get_mut(&node_id).ok_or(MountError::NotFound)?;
        if node.is_directory {
            return Err(MountError::IsDirectory);
        }
        if node.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            return Err(MountError::Expired);
        }
        ensure_data_loaded(&master_key, node)?;
        let current_len = node.data.as_ref().map_or(0, |data| data.len());
        let start = match offset {
            Some(value) => usize::try_from(value).map_err(|_| MountError::InvalidPath)?,
            None => current_len,
        };
        if constrained && start >= current_len {
            return Ok(0);
        }
        let mut write_len = bytes.len();
        if constrained {
            write_len = write_len.min(current_len - start);
        }
        if write_len == 0 {
            return Ok(0);
        }
        let end = start
            .checked_add(write_len)
            .ok_or(MountError::InvalidPath)?;
        let max_size =
            usize::try_from(vault_format::MAX_VAULT_PLAINTEXT_SIZE).unwrap_or(usize::MAX);
        if end > max_size {
            return Err(MountError::InvalidPath);
        }
        let data = node.data.get_or_insert_with(ProtectedBuffer::empty);
        if end > data.len() {
            data.resize(end, 0)
                .map_err(|error| MountError::Io(std::io::Error::other(error)))?;
        }
        data[start..end].copy_from_slice(&bytes[..write_len]);
        node.metadata.original_size = data.len() as u64;
        node.dirty = true;
        if node.dirty_since.is_none() {
            node.dirty_since = Some(Instant::now());
        }
        Ok(write_len)
    }

    /// Truncates or zero-extends a file to `new_size`.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`], [`MountError::IsDirectory`],
    /// [`MountError::Expired`], or decryption errors.
    pub fn set_len(&self, node_id: NodeId, new_size: u64) -> Result<(), MountError> {
        self.writable()?;
        let mut state = self.lock_state()?;
        state.cache.clear();
        let master_key = Arc::clone(&self.master_key);
        let node = state.nodes.get_mut(&node_id).ok_or(MountError::NotFound)?;
        if node.is_directory {
            return Err(MountError::IsDirectory);
        }
        if node.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            return Err(MountError::Expired);
        }
        let new_size = usize::try_from(new_size).map_err(|_| MountError::InvalidPath)?;
        if new_size as u64 > vault_format::MAX_VAULT_PLAINTEXT_SIZE {
            return Err(MountError::InvalidPath);
        }
        ensure_data_loaded(&master_key, node)?;
        let data = node.data.get_or_insert_with(ProtectedBuffer::empty);
        data.resize(new_size, 0)
            .map_err(|error| MountError::Io(std::io::Error::other(error)))?;
        node.metadata.original_size = new_size as u64;
        node.dirty = true;
        if node.dirty_since.is_none() {
            node.dirty_since = Some(Instant::now());
        }
        Ok(())
    }

    /// Creates a new empty file or directory and persists it immediately.
    ///
    /// # Errors
    ///
    /// Returns path, collision, parent-directory or I/O errors.
    pub fn create(&self, path: &str, is_directory: bool) -> Result<NodeId, MountError> {
        self.writable()?;
        let normalized = normalize_path(path)?;
        if normalized.is_empty() {
            return Err(MountError::AlreadyExists);
        }
        let key = path_key(&normalized);
        let mut state = self.lock_state()?;
        if state.index.contains_key(&key) {
            return Err(MountError::AlreadyExists);
        }
        let parent_path = parent_of(&normalized).to_owned();
        let parent_id = state
            .index
            .get(&path_key(&parent_path))
            .copied()
            .ok_or(MountError::NotFound)?;
        let parent = state.nodes.get(&parent_id).ok_or(MountError::NotFound)?;
        if !parent.is_directory {
            return Err(MountError::NotDirectory);
        }
        // Use the existing parent's canonical casing instead of the casing
        // supplied by the caller (Windows paths are case-insensitive and may
        // pass e.g. `WORK\file.txt` for a directory stored as `work`).
        let leaf = leaf_name(&normalized).to_owned();
        let relative_path = if parent.relative_path.is_empty() {
            leaf.clone()
        } else {
            format!("{}/{}", parent.relative_path, leaf)
        };
        let created_at = unix_timestamp_now().unwrap_or(0);
        let metadata = if is_directory {
            VaultMetadata::directory(&relative_path, created_at)?
        } else {
            let base = VaultMetadata::new(
                leaf,
                0,
                created_at,
                vault_format::guess_mime_type(&relative_path),
            )?;
            if relative_path.contains('/') {
                base.with_relative_path(&relative_path)?
            } else {
                base
            }
        };

        let id = state.next_id;
        state.next_id += 1;
        let node = Node {
            id,
            relative_path: relative_path.clone(),
            is_directory,
            metadata,
            disk_path: None,
            data: if is_directory {
                None
            } else {
                Some(ProtectedBuffer::empty())
            },
            dirty: !is_directory,
            dirty_since: if is_directory {
                None
            } else {
                Some(Instant::now())
            },
        };
        let canonical_key = path_key(&relative_path);
        state.index.insert(canonical_key.clone(), id);
        state.nodes.insert(id, node);
        // Persist immediately so an empty file/directory exists on disk before
        // any debounced write. If persistence fails, roll back the node.
        let flush_result = if is_directory {
            self.persist_directory_marker(&mut state, id)
        } else {
            self.flush_node_locked(&mut state, id)
        };
        if let Err(error) = flush_result {
            state.index.remove(&canonical_key);
            state.nodes.remove(&id);
            return Err(error);
        }
        Ok(id)
    }

    /// Checks whether a node may be deleted.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`] or [`MountError::DirectoryNotEmpty`].
    pub fn can_delete(&self, node_id: NodeId) -> Result<(), MountError> {
        self.writable()?;
        let state = self.lock_state()?;
        let node = state.nodes.get(&node_id).ok_or(MountError::NotFound)?;
        if node_id == ROOT_NODE_ID {
            return Err(MountError::DirectoryNotEmpty);
        }
        if node.is_directory && has_children(&state, &node.relative_path) {
            return Err(MountError::DirectoryNotEmpty);
        }
        Ok(())
    }

    /// Deletes a node and its `.vault` container (best-effort overwrite).
    ///
    /// # Errors
    ///
    /// Returns [`MountError::NotFound`] or [`MountError::DirectoryNotEmpty`].
    pub fn delete(&self, node_id: NodeId) -> Result<(), MountError> {
        self.writable()?;
        self.can_delete(node_id)?;
        let mut state = self.lock_state()?;
        state.cache.clear();
        if let Some(path) = state.nodes.get(&node_id).and_then(|n| n.disk_path.as_ref()) {
            crate::versions::delete(path)?;
        }
        let Some(node) = state.nodes.remove(&node_id) else {
            return Err(MountError::NotFound);
        };
        state.index.remove(&path_key(&node.relative_path));
        // Synthetic implicit directories may have children? can_delete already
        // checked; dropping the node is enough.
        Ok(())
    }

    /// Renames or moves a file or directory subtree.
    ///
    /// When `replace` is true an existing destination file is replaced.
    ///
    /// # Errors
    ///
    /// Returns path, collision, non-empty-directory or I/O errors.
    pub fn rename(&self, node_id: NodeId, new_path: &str, replace: bool) -> Result<(), MountError> {
        self.writable()?;
        let mut new_path = normalize_path(new_path)?;
        if new_path.is_empty() {
            return Err(MountError::InvalidPath);
        }
        let mut state = self.lock_state()?;
        state.cache.clear();
        let master_key = Arc::clone(&self.master_key);
        if node_id == ROOT_NODE_ID {
            return Err(MountError::InvalidPath);
        }
        let Some(node) = state.nodes.get(&node_id) else {
            return Err(MountError::NotFound);
        };
        // Canonicalize the destination parent's casing using the existing
        // node, because Windows may report the parent path in a different
        // case (`WORK\renamed.txt` while the node is stored as `work`).
        let destination_parent = parent_of(&new_path).to_owned();
        if let Some(parent_id) = state.index.get(&path_key(&destination_parent)).copied() {
            if let Some(parent) = state.nodes.get(&parent_id) {
                let leaf = leaf_name(&new_path).to_owned();
                new_path = if parent.relative_path.is_empty() {
                    leaf
                } else {
                    format!("{}/{}", parent.relative_path, leaf)
                };
            }
        }
        let old_path = node.relative_path.clone();
        if old_path == new_path {
            return Ok(());
        }
        let old_prefix = format!("{old_path}/");
        let new_prefix = format!("{new_path}/");
        let new_key = path_key(&new_path);

        let affected: Vec<NodeId> = state
            .nodes
            .values()
            .filter(|candidate| {
                candidate.id == node_id
                    || candidate
                        .relative_path
                        .to_lowercase()
                        .starts_with(&old_prefix.to_lowercase())
            })
            .map(|candidate| candidate.id)
            .collect();
        if affected.len() > 1 && state.index.contains_key(&new_key) {
            return Err(MountError::AlreadyExists);
        }

        // Parent of destination must exist and be a directory; if the parent
        // is inside the moved directory itself this is invalid.
        let new_parent = parent_of(&new_path).to_owned();
        if let Some(parent_id) = state.index.get(&path_key(&new_parent)).copied() {
            let is_inside_moved = state.nodes.get(&parent_id).is_some_and(|parent| {
                parent.relative_path == old_path
                    || parent
                        .relative_path
                        .to_lowercase()
                        .starts_with(&old_prefix.to_lowercase())
            });
            if is_inside_moved {
                return Err(MountError::InvalidPath);
            }
            let Some(parent) = state.nodes.get(&parent_id) else {
                return Err(MountError::NotFound);
            };
            if !parent.is_directory {
                return Err(MountError::NotDirectory);
            }
        } else {
            return Err(MountError::NotFound);
        }

        // A replacement is committed by one atomic rename over the target
        // container. Do not remove the original from either index before then.
        let replacement = state
            .index
            .get(&new_key)
            .copied()
            .filter(|id| !affected.contains(id));
        let mut target = None;
        if let Some(id) = replacement {
            if !replace {
                return Err(MountError::AlreadyExists);
            }
            let existing = state.nodes.get(&id).ok_or(MountError::NotFound)?;
            if existing.is_directory != node.is_directory {
                return Err(MountError::InvalidPath);
            }
            if existing.is_directory && has_children(&state, &existing.relative_path) {
                return Err(MountError::DirectoryNotEmpty);
            }
            target = existing.disk_path.clone();
        }

        // Persist dirty originals first so an interrupted tree move has a
        // complete rollback image, including newly created files.
        if let Some(id) = replacement {
            self.flush_node_locked(&mut state, id)?;
            if let Some(dest) = &target {
                if !state.nodes[&id].is_directory {
                    crate::versions::snapshot(dest, &master_key, "")?;
                }
            }
        }
        for id in &affected {
            self.flush_node_locked(&mut state, *id)?;
        }
        // Prepare the encrypted destinations before publishing the journal.
        struct PendingMove {
            id: NodeId,
            new_relative: String,
            metadata: VaultMetadata,
            encoded: Vec<u8>,
            old_disk_path: Option<PathBuf>,
            new_disk_path: PathBuf,
        }
        let mut pending = Vec::with_capacity(affected.len());
        for id in &affected {
            let node = state.nodes.get(id).ok_or(MountError::NotFound)?;
            let new_relative = if node.relative_path == old_path {
                new_path.clone()
            } else {
                let suffix = node
                    .relative_path
                    .strip_prefix(&old_prefix)
                    .ok_or(MountError::InvalidPath)?;
                format!("{new_prefix}{suffix}")
            };
            let mut metadata = node.metadata.clone();
            let leaf = leaf_name(&new_relative).to_owned();
            metadata.original_name = leaf;
            metadata.relative_path = if new_relative.contains('/') {
                Some(new_relative.clone())
            } else {
                None
            };
            metadata.validate()?;
            let data = if node.is_directory {
                ProtectedBuffer::empty()
            } else if let Some(data) = &node.data {
                ProtectedBuffer::try_from_slice(data)
                    .map_err(|error| MountError::Io(std::io::Error::other(error)))?
            } else {
                let Some(disk_path) = &node.disk_path else {
                    return Err(MountError::NotFound);
                };
                decrypt_file(&master_key, disk_path)?.into_parts().1
            };
            metadata.original_size = data.len() as u64;
            let new_disk_path = match target.take().or_else(|| {
                if affected.len() == 1 && replacement.is_none() {
                    node.disk_path.clone()
                } else {
                    None
                }
            }) {
                Some(path) => path,
                None => unique_vault_path(&self.vault_dir)?,
            };
            let encoded = encrypt_bytes_with_options(
                &master_key,
                &data,
                &metadata,
                EncryptOptions {
                    suite: self.new_file_suite,
                    ..EncryptOptions::default()
                },
            )?;
            pending.push(PendingMove {
                id: *id,
                new_relative,
                metadata,
                encoded,
                old_disk_path: node.disk_path.clone(),
                new_disk_path,
            });
        }

        let journaled = pending.len() > 1
            || pending.iter().any(|item| {
                item.old_disk_path
                    .as_ref()
                    .is_some_and(|p| p != &item.new_disk_path)
            });
        if journaled {
            let records = pending
                .iter()
                .map(|item| {
                    transaction::Record::new(
                        item.old_disk_path.as_deref(),
                        &item.new_disk_path,
                        &item.encoded,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            transaction::begin(&self.vault_dir, &master_key, &records)?;
        }
        for item in &pending {
            if let Err(error) = write_atomic_container(&item.new_disk_path, &item.encoded) {
                if journaled {
                    self.finish_move();
                }
                return Err(error);
            }
        }

        if let Some(id) = replacement {
            state.nodes.remove(&id);
            state.index.remove(&new_key);
        }
        // Remove old index entries for all affected nodes.
        for item in &pending {
            let old_key = state
                .nodes
                .get(&item.id)
                .map(|node| path_key(&node.relative_path));
            if let Some(old_key) = old_key {
                state.index.remove(&old_key);
            }
        }
        // Install new paths and metadata.
        for item in &pending {
            let Some(node) = state.nodes.get_mut(&item.id) else {
                continue;
            };
            node.relative_path = item.new_relative.clone();
            node.metadata = item.metadata.clone();
            node.disk_path = Some(item.new_disk_path.clone());
            node.data = None;
            node.dirty = false;
            node.dirty_since = None;
            state.index.insert(path_key(&item.new_relative), item.id);
        }
        if journaled {
            self.finish_move();
        }
        Ok(())
    }

    fn finish_move(&self) {
        if let Err(error) = transaction::recover(&self.vault_dir, &self.master_key) {
            self.recovery_pending.store(true, Ordering::Release);
            self.set_last_error(Some(format!("Move cleanup pending: {error}")));
        }
    }

    fn persist_directory_marker(
        &self,
        state: &mut FsState,
        node_id: NodeId,
    ) -> Result<(), MountError> {
        let node = state.nodes.get(&node_id).ok_or(MountError::NotFound)?;
        let metadata = node.metadata.clone();
        let destination = match &node.disk_path {
            Some(path) => path.clone(),
            None => unique_vault_path(&self.vault_dir)?,
        };
        let container = encrypt_bytes_with_options(
            &self.master_key,
            &[],
            &metadata,
            EncryptOptions {
                suite: self.new_file_suite,
                ..EncryptOptions::default()
            },
        )?;
        write_atomic_container(&destination, &container)?;
        if let Some(node) = state.nodes.get_mut(&node_id) {
            node.disk_path = Some(destination);
        }
        Ok(())
    }

    fn flush_node_locked(&self, state: &mut FsState, node_id: NodeId) -> Result<(), MountError> {
        let Some(node) = state.nodes.get(&node_id) else {
            return Ok(());
        };
        if !node.dirty || node.is_directory {
            return Ok(());
        }
        let mut metadata = node.metadata.clone();
        let data = node.data.as_deref().map_or(&[][..], |data| data);
        metadata.original_size = data.len() as u64;
        metadata.validate()?;
        let target_existing = node.disk_path.clone();
        let target = match &target_existing {
            Some(path) => path.clone(),
            None => unique_vault_path(&self.vault_dir)?,
        };
        let container = encrypt_bytes_with_options(
            &self.master_key,
            data,
            &metadata,
            EncryptOptions {
                suite: self.new_file_suite,
                ..EncryptOptions::default()
            },
        )?;
        crate::versions::write(&target, &self.master_key, &container)?;
        if let Some(node) = state.nodes.get_mut(&node_id) {
            node.metadata = metadata;
            node.disk_path = Some(target);
            node.data = None;
            node.dirty = false;
            node.dirty_since = None;
        }
        Ok(())
    }

    /// Synchronously persists a node's dirty data (if any).
    ///
    /// # Errors
    ///
    /// Returns persistence errors.
    pub fn flush_node(&self, node_id: NodeId) -> Result<(), MountError> {
        let mut state = self.lock_state()?;
        self.flush_node_locked(&mut state, node_id)
    }

    /// Flushes all dirty files whose debounce delay has elapsed.
    /// Returns the number of files flushed.
    ///
    /// # Errors
    ///
    /// Returns the first persistence error after continuing with other files.
    pub fn flush_due(&self, now: Instant) -> Result<usize, MountError> {
        self.flush_internal(Some(now))
    }

    /// Flushes every dirty file immediately.
    ///
    /// # Errors
    ///
    /// Returns the first persistence error after attempting all files.
    pub fn flush_all(&self) -> Result<usize, MountError> {
        self.flush_internal(None)
    }

    fn flush_internal(&self, due_before: Option<Instant>) -> Result<usize, MountError> {
        let mut state = self.lock_state()?;
        let ids: Vec<NodeId> = state
            .nodes
            .values()
            .filter(|node| {
                node.dirty
                    && match (due_before, node.dirty_since) {
                        (Some(now), Some(since)) => {
                            now.saturating_duration_since(since) >= self.flush_delay
                        }
                        (None, _) => true,
                        (Some(_), None) => true,
                    }
            })
            .map(|node| node.id)
            .collect();
        let mut flushed = 0usize;
        let mut first_error: Option<MountError> = None;
        for id in ids {
            match self.flush_node_locked(&mut state, id) {
                Ok(()) => flushed += 1,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            self.set_last_error(Some(error.to_string()));
            Err(error)
        } else {
            self.set_last_error(None);
            Ok(flushed)
        }
    }

    /// Number of dirty files waiting to be persisted.
    #[must_use]
    pub fn dirty_count(&self) -> usize {
        self.lock_state()
            .map(|state| state.nodes.values().filter(|node| node.dirty).count())
            .unwrap_or(0)
    }
}

fn node_attr(node: &Node) -> NodeAttr {
    let name = if node.id == ROOT_NODE_ID {
        String::new()
    } else {
        leaf_name(&node.relative_path).to_owned()
    };
    let size = if node.is_directory {
        0
    } else if let Some(data) = &node.data {
        data.len() as u64
    } else {
        node.metadata.original_size
    };
    NodeAttr {
        id: node.id,
        name,
        relative_path: node.relative_path.clone(),
        is_directory: node.is_directory,
        size,
        created_at: node.metadata.created_at,
        mime_type: node.metadata.mime_type.clone(),
        expires_at: node.metadata.expires_at,
    }
}

fn ensure_ancestors(state: &mut FsState, path: &str, now: u64) {
    let mut components: Vec<&str> = path.split('/').collect();
    components.pop();
    let mut current = String::new();
    for component in components {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(component);
        let key = path_key(&current);
        if state.index.contains_key(&key) {
            continue;
        }
        let Ok(metadata) = VaultMetadata::directory(&current, now) else {
            continue;
        };
        let id = state.next_id;
        state.next_id += 1;
        state.index.insert(key, id);
        state.nodes.insert(
            id,
            Node {
                id,
                relative_path: current.clone(),
                is_directory: true,
                metadata,
                disk_path: None,
                data: None,
                dirty: false,
                dirty_since: None,
            },
        );
    }
}

fn ensure_data_loaded(master_key: &MasterKey, node: &mut Node) -> Result<(), MountError> {
    if node.data.is_some() {
        return Ok(());
    }
    let data = if let Some(disk_path) = &node.disk_path {
        decrypt_file(master_key, disk_path)?.into_parts().1
    } else {
        ProtectedBuffer::empty()
    };
    node.data = Some(data);
    Ok(())
}

fn has_children(state: &FsState, directory_path: &str) -> bool {
    let directory_lower = directory_path.to_lowercase();
    state.nodes.values().any(|node| {
        node.relative_path.to_lowercase() != directory_lower
            && parent_of(&node.relative_path).to_lowercase() == directory_lower
    })
}

fn normalize_path(input: &str) -> Result<String, MountError> {
    let replaced = input.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.contains('\0')
            || component.contains(':')
        {
            return Err(MountError::InvalidPath);
        }
        components.push(component);
    }
    Ok(components.join("/"))
}

fn path_key(path: &str) -> String {
    path.to_lowercase()
}

fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn leaf_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn unique_vault_path(vault_dir: &Path) -> Result<PathBuf, MountError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for _ in 0..32 {
        let mut random = [0u8; 12];
        crypto::fill_random(&mut random)?;
        let mut name = String::with_capacity(32 + 6);
        for byte in random {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(".vault");
        let candidate = vault_dir.join(name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(MountError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique vault file name",
    )))
}

fn write_atomic_container(destination: &Path, bytes: &[u8]) -> Result<(), MountError> {
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut temp_path = None;
    let mut temp_file = None;
    for _ in 0..16 {
        let mut random = [0u8; 10];
        crypto::fill_random(&mut random)?;
        let mut name = String::from(".ciphersneaker-mount-");
        for byte in random {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(".tmp");
        let candidate = parent.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temp_path = Some(candidate);
                temp_file = Some(file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(MountError::Io(error)),
        }
    }
    let Some(temp_path) = temp_path else {
        return Err(MountError::Io(std::io::Error::other(
            "could not create a mount temporary file",
        )));
    };
    let Some(mut file) = temp_file else {
        return Err(MountError::Io(std::io::Error::other(
            "could not create a mount temporary file",
        )));
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        crate::vault_format::normalize_file_timestamps(&temp_path)
            .map_err(std::io::Error::other)?;
        // std::fs::rename replaces an existing destination atomically on Windows.
        fs::rename(&temp_path, destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result.map_err(MountError::Io)
}

/// Holds the vault directory lock file for the lifetime of a mount.
pub struct VaultLock {
    path: PathBuf,
    owner: Option<fs::File>,
}

impl VaultLock {
    /// Acquires `.ciphersneaker-mount.lock` in `vault_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::Locked`] if another live process owns the lock,
    /// or I/O errors.
    pub fn acquire(vault_dir: &Path) -> Result<Self, MountError> {
        let path = vault_dir.join(MOUNT_LOCK_FILE);
        for attempt in 0..2 {
            let mut options = OpenOptions::new();
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Keep the lock file readable, but deny replacement while publishing the PID.
                options.share_mode(1);
            }
            match options.write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    write!(file, "{}", std::process::id())?;
                    file.flush()?;
                    return Ok(Self {
                        path,
                        owner: Some(file),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let owner_pid = fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    let stale = match owner_pid {
                        Some(pid) => !process_is_alive(pid),
                        None => true,
                    };
                    if stale && attempt == 0 {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    return Err(MountError::Locked);
                }
                Err(error) => return Err(MountError::Io(error)),
            }
        }
        Err(MountError::Locked)
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        self.owner.take();
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
fn process_is_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    if pid == 0 {
        return false;
    }
    // SAFETY: OpenProcess does not dereference user pointers; a returned
    // handle is closed immediately.
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(not(windows))]
fn process_is_alive(_pid: u32) -> bool {
    false
}

/// Background worker that flushes dirty files after the debounce delay.
struct FlushWorker {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl FlushWorker {
    fn start(fs: Arc<VaultFs>) -> Result<Self, MountError> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("ciphersneaker-flush".to_owned())
            .spawn(move || loop {
                let (lock, condvar) = &*worker_stop;
                let guard = match lock.lock() {
                    Ok(guard) => guard,
                    Err(_) => break,
                };
                if *guard {
                    break;
                }
                let (guard, _) = match condvar.wait_timeout(guard, Duration::from_millis(50)) {
                    Ok(result) => result,
                    Err(_) => break,
                };
                let should_stop = *guard;
                drop(guard);
                if should_stop {
                    break;
                }
                if fs.dirty_count() > 0 {
                    let _ = fs.flush_due(Instant::now());
                }
            })
            .map_err(MountError::Io)?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    fn stop(&mut self) {
        let (lock, condvar) = &*self.stop;
        if let Ok(mut guard) = lock.lock() {
            *guard = true;
            condvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FlushWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A mounted Work Session drive. Dropping it unmounts and wipes caches.
pub struct MountedVault {
    fs: Arc<VaultFs>,
    driver: Option<Box<dyn DriverHandle>>,
    worker: Option<FlushWorker>,
    lock: Option<Arc<VaultLock>>,
    info: MountInfo,
    stopped: AtomicBool,
}

/// Active mount metadata shown in the UI.
#[derive(Debug, Clone)]
pub struct MountInfo {
    /// Mounted drive path such as `Z:`.
    pub drive_path: String,
    /// Backend engine name.
    pub engine: &'static str,
    /// Whether native WinFsp was used.
    pub winfsp: bool,
}

/// A failed final flush while locking an active Work Session drive.
///
/// The mount has already been torn down and its master key, plaintext buffers
/// and directory lock have been released when this value is returned.
#[derive(Debug)]
pub(crate) struct MountLockError {
    /// Persistence error from the final flush.
    pub(crate) error: MountError,
    /// Dirty files whose pending changes were discarded with the mount.
    pub(crate) unsaved_files: usize,
}

/// Platform driver abstraction for the mounted filesystem.
trait DriverHandle: Send {
    fn unmount(&mut self);
}

impl MountedVault {
    /// Builds a mount without a native driver or background flush worker.
    #[cfg(test)]
    pub(crate) fn from_test_parts(fs: Arc<VaultFs>, lock: Arc<VaultLock>) -> Self {
        Self {
            fs,
            driver: None,
            worker: None,
            lock: Some(lock),
            info: MountInfo {
                drive_path: "Z:".to_owned(),
                engine: "test",
                winfsp: false,
            },
            stopped: AtomicBool::new(false),
        }
    }

    /// Mounts the vault natively through WinFsp.
    ///
    /// On Windows this requires `winfsp-x64.dll` to be installed. The vault is
    /// locked against concurrent mounts and a background worker persists dirty
    /// files after the 300 ms debounce delay.
    ///
    /// # Errors
    ///
    /// Returns [`MountError::WinFspMissing`] when WinFsp is not installed,
    /// [`MountError::Locked`] when the vault is already mounted, or other
    /// mount/I/O errors.
    pub fn mount(master_key: Arc<MasterKey>, vault_dir: &Path) -> Result<Self, MountError> {
        Self::mount_locked(
            master_key,
            vault_dir,
            Arc::new(VaultLock::acquire(vault_dir)?),
            false,
        )
    }

    pub(crate) fn mount_locked(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        lock: Arc<VaultLock>,
        read_only: bool,
    ) -> Result<Self, MountError> {
        Self::mount_locked_with_suite(
            master_key,
            vault_dir,
            lock,
            read_only,
            CipherSuite::default(),
        )
    }

    pub(crate) fn mount_locked_with_suite(
        master_key: Arc<MasterKey>,
        vault_dir: &Path,
        lock: Arc<VaultLock>,
        read_only: bool,
        new_file_suite: CipherSuite,
    ) -> Result<Self, MountError> {
        if lock.path != vault_dir.join(MOUNT_LOCK_FILE) {
            return Err(MountError::InvalidPath);
        }
        let fs = VaultFs::open_mode_with_suite(
            master_key,
            vault_dir,
            DEFAULT_FLUSH_DELAY,
            read_only,
            new_file_suite,
        )?;
        let worker = FlushWorker::start(Arc::clone(&fs))?;

        #[cfg(windows)]
        let (driver, info) = match winfsp::WinFspDriver::mount(Arc::clone(&fs)) {
            Ok((driver, drive_path)) => (
                Some(Box::new(driver) as Box<dyn DriverHandle>),
                MountInfo {
                    drive_path,
                    engine: "WinFsp (native)",
                    winfsp: true,
                },
            ),
            Err(error) => {
                drop(worker);
                drop(lock);
                return Err(error);
            }
        };
        #[cfg(not(windows))]
        let (driver, info): (Option<Box<dyn DriverHandle>>, MountInfo) = {
            drop(worker);
            drop(lock);
            return Err(MountError::Unsupported);
        };

        Ok(Self {
            fs,
            driver,
            worker: Some(worker),
            lock: Some(lock),
            info,
            stopped: AtomicBool::new(false),
        })
    }

    /// Mount information (drive path and engine).
    #[must_use]
    pub fn info(&self) -> &MountInfo {
        &self.info
    }

    /// Access to the backing filesystem (mostly for diagnostics and tests).
    #[must_use]
    pub fn fs(&self) -> &Arc<VaultFs> {
        &self.fs
    }

    /// Flushes pending writes and unmounts the drive normally.
    ///
    /// # Errors
    ///
    /// Returns the first flush error, but still completes the unmount and
    /// cleanup.
    pub fn normal_unmount(mut self) -> Result<(), MountError> {
        self.try_unmount()
    }

    /// Stops I/O, flushes pending writes and then tears down the mount.
    ///
    /// The mount is consumed, so the driver, flush worker, plaintext buffers,
    /// master key and directory lock are released on both success and failure.
    /// A failed flush is reported with the number of discarded dirty files;
    /// callers must show that error to the user.
    ///
    /// # Errors
    ///
    /// Returns [`MountLockError`] when the final flush could not save every
    /// pending file. The mount is still torn down.
    pub(crate) fn lock_and_release(mut self) -> Result<(), MountLockError> {
        self.stop_io();
        match self.fs.flush_all() {
            Ok(_) => Ok(()),
            Err(error) => {
                let unsaved_files = self.fs.dirty_count();
                Err(MountLockError {
                    error,
                    unsaved_files,
                })
            }
        }
    }

    /// Keep ownership of pending buffers and the vault lock on failure.
    pub(crate) fn try_unmount(&mut self) -> Result<(), MountError> {
        self.stop_io();
        self.fs.flush_all()?;
        self.lock.take();
        Ok(())
    }

    /// Discard outstanding changes for explicit panic lock only.
    pub fn force_unmount(mut self) {
        self.stop_io();
    }

    pub(crate) fn stop_io(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(mut driver) = self.driver.take() {
            driver.unmount();
        }
        if let Some(mut worker) = self.worker.take() {
            worker.stop();
        }
    }
}

impl Drop for MountedVault {
    fn drop(&mut self) {
        if let Some(mut driver) = self.driver.take() {
            driver.unmount();
        }
        if let Some(mut worker) = self.worker.take() {
            worker.stop();
        }
    }
}

#[cfg(windows)]
pub mod winfsp;

#[cfg(test)]
mod tests;
