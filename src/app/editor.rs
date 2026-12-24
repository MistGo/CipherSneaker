use super::*;

/// In-memory text editor state for creating or editing a vault text file.
/// Plaintext lives only in this zeroizing buffer until saved encrypted.
pub struct TextEditorState {
    /// Existing `.vault` container path; `None` for a new file.
    pub disk_path: Option<PathBuf>,
    /// Existing metadata; `None` for a new file.
    pub metadata: Option<VaultMetadata>,
    /// Virtual path input (editable for new files).
    pub path_input: String,
    /// Page-locked UTF-8 editor buffer, wiped on drop.
    pub text: ProtectedText,
    /// Whether the buffer changed since open/save.
    pub dirty: bool,
    /// Last editor error.
    pub error: Option<String>,
    /// Last editor status.
    pub message: Option<String>,
}

impl TextEditorState {
    fn new_file() -> Self {
        Self {
            disk_path: None,
            metadata: None,
            path_input: "note.txt".to_owned(),
            text: ProtectedText::new(),
            dirty: false,
            error: None,
            message: None,
        }
    }
}

impl CipherSneakerApp {
    /// Opens the internal editor for a new text file.
    pub fn open_new_editor(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.viewer = None;
        self.editor = Some(TextEditorState::new_file());
    }

    /// Opens a text entry in the internal editor.
    pub fn open_editor_for_entry(&mut self, index: usize) {
        if self.daily.read_only() {
            return;
        }
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        if entry.metadata.is_directory {
            self.status_message = Some("Directory entries cannot be edited as text.".to_owned());
            return;
        }
        if entry.metadata.is_expired(unix_timestamp_now().unwrap_or(0)) {
            self.refresh_entries();
            self.status_message = Some("This file has expired.".to_owned());
            return;
        }
        let Some(key) = &self.master_key else {
            return;
        };
        let decrypted = match decrypt_file(key, &entry.disk_path) {
            Ok(decrypted) => decrypted,
            Err(error) => {
                self.status_message = Some(format!("Could not open file for editing: {error}"));
                return;
            }
        };
        if !looks_like_text(decrypted.plaintext()) {
            self.status_message = Some(
                "File is not UTF-8 text (or contains binary control bytes); binary editing is not supported."
                    .to_owned(),
            );
            return;
        }
        let (_, plaintext) = decrypted.into_parts();
        let text = match ProtectedText::from_buffer(plaintext) {
            Ok(text) => text,
            Err(_) => {
                self.status_message =
                    Some("File is not valid UTF-8 text; export it to edit externally.".to_owned());
                return;
            }
        };
        self.viewer = None;
        self.editor = Some(TextEditorState {
            disk_path: Some(entry.disk_path),
            metadata: Some(entry.metadata.clone()),
            path_input: entry.metadata.relative_path_str().to_owned(),
            text,
            dirty: false,
            error: None,
            message: None,
        });
    }

    /// Saves the internal editor buffer directly into an encrypted `.vault`.
    pub fn save_editor(&mut self) {
        if self.daily.read_only() {
            return;
        }
        self.range_cache.clear();
        let Some(key) = self.master_key.clone() else {
            if let Some(editor) = &mut self.editor {
                editor.error = Some("Vault is locked.".to_owned());
            }
            return;
        };
        let options = EncryptOptions {
            suite: self.preferences.new_file_suite,
            ..EncryptOptions::default()
        };
        let outcome: Result<(PathBuf, VaultMetadata), String> = {
            let Some(editor) = self.editor.as_mut() else {
                return;
            };
            editor.error = None;
            editor.message = None;
            if let Some(disk_path) = editor.disk_path.clone() {
                match editor.metadata.clone() {
                    Some(metadata) => {
                        update_text_entry(&key, &disk_path, &metadata, &editor.text, options)
                            .map(|metadata| (disk_path, metadata))
                    }
                    None => Err("Existing file metadata is missing.".to_owned()),
                }
            } else {
                let normalized = match normalize_editor_path(&editor.path_input) {
                    Ok(path) => path,
                    Err(error) => {
                        editor.error = Some(error);
                        return;
                    }
                };
                let collision = self.entries.iter().any(|entry| {
                    entry
                        .metadata
                        .relative_path_str()
                        .eq_ignore_ascii_case(&normalized)
                });
                if collision {
                    Err(format!(
                        "A file or directory named {normalized} already exists."
                    ))
                } else {
                    create_text_entry(&key, &self.vault_dir, &normalized, &editor.text, options)
                }
            }
        };
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        match outcome {
            Ok((disk_path, metadata)) => {
                let saved_path = metadata.relative_path_str().to_owned();
                editor.disk_path = Some(disk_path);
                editor.path_input = metadata.relative_path_str().to_owned();
                editor.metadata = Some(metadata);
                editor.dirty = false;
                editor.error = None;
                editor.message = Some(
                    "Saved directly into the encrypted vault (AEAD and SHA-256 verified)."
                        .to_owned(),
                );
                let message = editor.message.clone();
                self.status_message = message;
                self.audit_record(
                    audit::AuditCategory::Operation,
                    format!("Document saved: {saved_path}"),
                );
                self.refresh_entries();
            }
            Err(error) => editor.error = Some(error),
        }
    }

    /// Closes the internal text editor and wipes its plaintext buffer.
    pub fn close_editor(&mut self) {
        self.editor = None;
    }
}

fn normalize_editor_path(input: &str) -> Result<String, String> {
    let replaced = input.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() {
        return Err("Enter a virtual path such as note.txt or Docs/note.md.".to_owned());
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err("Path contains an empty, '.' or '..' component.".to_owned());
        }
        components.push(component);
    }
    Ok(components.join("/"))
}

fn create_text_entry(
    key: &MasterKey,
    vault_dir: &Path,
    relative_path: &str,
    text: &str,
    options: EncryptOptions,
) -> Result<(PathBuf, VaultMetadata), String> {
    let leaf = relative_path.rsplit('/').next().unwrap_or(relative_path);
    let created_at = unix_timestamp_now().map_err(|error| error.to_string())?;
    let base = VaultMetadata::new(leaf, text.len() as u64, created_at, "text/plain")
        .map_err(|error| error.to_string())?;
    let metadata = if relative_path.contains('/') {
        base.with_relative_path(relative_path)
            .map_err(|error| error.to_string())?
    } else {
        base
    };
    let container = encrypt_bytes_with_options(key, text.as_bytes(), &metadata, options)
        .map_err(|error| error.to_string())?;
    let destination = unique_vault_path(vault_dir).map_err(|error| error.to_string())?;
    crate::versions::write(&destination, key, &container).map_err(|error| error.to_string())?;
    Ok((destination, metadata))
}

fn update_text_entry(
    key: &MasterKey,
    disk_path: &Path,
    metadata: &VaultMetadata,
    text: &str,
    options: EncryptOptions,
) -> Result<VaultMetadata, String> {
    let mut updated = metadata.clone();
    if updated.is_directory {
        return Err("Directory markers cannot be edited as text.".to_owned());
    }
    updated.original_size = text.len() as u64;
    updated.validate().map_err(|error| error.to_string())?;
    let container = encrypt_bytes_with_options(key, text.as_bytes(), &updated, options)
        .map_err(|error| error.to_string())?;
    crate::versions::write(disk_path, key, &container).map_err(|error| error.to_string())?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_backend_creates_and_updates_encrypted_text_files() {
        assert_eq!(
            normalize_editor_path("\\Docs\\note.md").unwrap(),
            "Docs/note.md"
        );
        assert_eq!(normalize_editor_path("/note.txt/").unwrap(), "note.txt");
        for invalid in ["", "/", "Docs/../x", "Docs//x"] {
            assert!(normalize_editor_path(invalid).is_err());
        }

        let unique = format!(
            "ciphersneaker-editor-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let base = std::env::temp_dir().join(unique);
        fs::create_dir_all(&base).unwrap();
        let key = MasterKey::from_bytes([0x7c; 32]);
        let (disk_path, metadata) = create_text_entry(
            &key,
            &base,
            "Docs/note.md",
            "hello editor",
            EncryptOptions::default(),
        )
        .unwrap();
        assert!(disk_path.is_file());
        assert_eq!(metadata.relative_path_str(), "Docs/note.md");
        assert_eq!(metadata.original_size, 12);
        assert_eq!(metadata.mime_type, "text/plain");
        assert_eq!(read_metadata_from_file(&key, &disk_path).unwrap(), metadata);
        let decrypted = decrypt_file(&key, &disk_path).unwrap();
        assert_eq!(decrypted.plaintext(), b"hello editor");

        let updated = update_text_entry(
            &key,
            &disk_path,
            &metadata,
            "changed text",
            EncryptOptions::default(),
        )
        .unwrap();
        assert_eq!(crate::versions::list(&disk_path, &key).unwrap().len(), 1);
        assert_eq!(updated.original_size, 12);
        assert_eq!(updated.relative_path_str(), "Docs/note.md");
        assert_eq!(read_metadata_from_file(&key, &disk_path).unwrap(), updated);
        assert_eq!(
            decrypt_file(&key, &disk_path).unwrap().plaintext(),
            b"changed text"
        );
        assert!(fs::read_dir(&base).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".ciphersneaker-")));

        // Only UTF-8-valid text is accepted by the editor loader path.
        let binary_path = base.join("bin.vault");
        let bin_meta = VaultMetadata::new("bin.bin", 2, 1, "application/octet-stream").unwrap();
        let container =
            encrypt_bytes_with_options(&key, &[0xff, 0xfe], &bin_meta, EncryptOptions::default())
                .unwrap();
        crate::vault_format::write_atomic_file(&binary_path, &container).unwrap();
        let binary = decrypt_file(&key, &binary_path).unwrap();
        assert!(std::str::from_utf8(binary.plaintext()).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn editor_honours_an_explicit_aes_suite_option() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "ciphersneaker-editor-aes-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&base).unwrap();
        let key = MasterKey::from_bytes([0x7d; 32]);
        let options = EncryptOptions {
            suite: CipherSuite::Aes256Gcm,
            ..EncryptOptions::default()
        };
        let (path, metadata) =
            create_text_entry(&key, &base, "Docs/aes.txt", "first", options).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let times = fs::metadata(&path).unwrap();
            let expected = (crate::vault_format::NORMALIZED_FILESYSTEM_UNIX_SECONDS
                + 11_644_473_600)
                * 10_000_000;
            assert_eq!(times.creation_time(), expected);
            assert_eq!(times.last_access_time(), expected);
            assert_eq!(times.last_write_time(), expected);
        }
        let raw = fs::read(&path).unwrap();
        assert_eq!(u16::from_be_bytes(raw[64..66].try_into().unwrap()), 2);
        assert_eq!(&raw[..8], &crate::vault_format::MAGIC);
        assert_eq!(decrypt_file(&key, &path).unwrap().plaintext(), b"first");

        let updated = update_text_entry(&key, &path, &metadata, "second", options).unwrap();
        assert_eq!(updated.original_size, 6);
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let times = fs::metadata(&path).unwrap();
            let expected = (crate::vault_format::NORMALIZED_FILESYSTEM_UNIX_SECONDS
                + 11_644_473_600)
                * 10_000_000;
            assert_eq!(times.creation_time(), expected);
            assert_eq!(times.last_access_time(), expected);
            assert_eq!(times.last_write_time(), expected);
        }
        let raw = fs::read(&path).unwrap();
        assert_eq!(u16::from_be_bytes(raw[64..66].try_into().unwrap()), 2);
        assert_eq!(decrypt_file(&key, &path).unwrap().plaintext(), b"second");
        assert_eq!(crate::versions::list(&path, &key).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&base);
    }
}
