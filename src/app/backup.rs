//! Independent, versioned snapshots. Only existing ciphertext and wrapped
//! settings go on the backup medium. The manifest authenticates both.
use super::{doctor_ui::Space, jobs::Progress, verified};
use crate::{
    auth::{Keyfile, VaultConfig, VAULT_CONFIG_FILE},
    crypto::{self, MasterKey},
    mount::transaction,
    vault_format::{self as vf, VaultMetadata},
};
use eframe::egui;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const SETTINGS: &str = "settings.json";
const MANIFEST: &str = "snapshot.cs";
const RECEIPT: &str = "last-test.cs";
const INVENTORY: &str = ".cryptosneaker-inventory";
const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
type Result<T> = std::result::Result<T, String>;
type Hash = [u8; 32];

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Serialize, Deserialize)]
struct Item {
    name: String,
    size: u64,
    hash: Hash,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    version: u32,
    created: u64,
    settings: Hash,
    items: Vec<Item>,
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    manifest: Hash,
    time: u64,
}

#[derive(Default)]
pub(super) struct Credentials {
    pub recovery: bool,
    pub secret: Zeroizing<String>,
    pub totp: Zeroizing<String>,
    pub keyfile: Option<Keyfile>,
}

impl Credentials {
    fn unlock(&self, path: &Path) -> Result<MasterKey> {
        let mut config = VaultConfig::load(path).map_err(err)?;
        if self.recovery {
            config.recover_master_key(&self.secret).map_err(err)
        } else {
            config
                .unlock(self.secret.as_bytes(), self.keyfile.as_ref(), &self.totp)
                .map(|session| session.into_master_key())
                .map_err(err)
        }
    }
}

fn now() -> Result<u64> {
    vf::unix_timestamp_now().map_err(err)
}
fn unique() -> Result<String> {
    let mut random = [0; 12];
    crypto::fill_random(&mut random).map_err(err)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

fn regular(path: &Path) -> Result<File> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(err)?;
    let meta = file.metadata().map_err(err)?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err("Unexpected link or non-file in snapshot.".into());
    }
    Ok(file)
}

pub(super) fn bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut input = regular(path)?;
    if input.metadata().map_err(err)?.len() > max {
        return Err("Backup metadata exceeds the size limit.".into());
    }
    let mut bytes = Vec::new();
    input.read_to_end(&mut bytes).map_err(err)?;
    Ok(bytes)
}

pub(super) fn seal<T: Serialize>(
    path: &Path,
    key: &MasterKey,
    label: &[u8],
    value: &T,
) -> Result<()> {
    let key = MasterKey::from_secret(key.derive_subkey(None, label).map_err(err)?);
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(err)?);
    let meta = VaultMetadata::new(
        "backup.json",
        bytes.len() as u64,
        now()?,
        "application/json",
    )
    .map_err(err)?;
    let encoded = vf::encrypt_bytes(&key, &bytes, &meta).map_err(err)?;
    if bytes.len() as u64 > MAX_MANIFEST || encoded.len() as u64 > MAX_MANIFEST {
        return Err("Snapshot index too large.".into());
    }
    vf::write_atomic_file(path, &encoded).map_err(err)
}

pub(super) fn unseal<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    key: &MasterKey,
    label: &[u8],
) -> Result<T> {
    let key = MasterKey::from_secret(key.derive_subkey(None, label).map_err(err)?);
    if vf::read_metadata_from_bytes(&key, bytes)
        .map_err(err)?
        .original_size
        > MAX_MANIFEST
    {
        return Err("Snapshot index too large.".into());
    }
    let decoded = vf::decrypt_bytes(&key, bytes).map_err(err)?;
    serde_json::from_slice(decoded.plaintext()).map_err(err)
}

const INDEX_KEY: &[u8] = b"CryptoSneaker/backup/index/v1";
const TEST_KEY: &[u8] = b"CryptoSneaker/backup/test/v1";

fn payload(i: usize) -> String {
    format!("{i:08x}.bin")
}

fn allowed(name: &str) -> bool {
    name == super::daily::FILE
        || name == INVENTORY
        || (vf::has_vault_extension(Path::new(name)) && vf::validate_original_name(name).is_ok())
}

fn source_files(root: &Path) -> Result<BTreeMap<String, crate::win_security::FileVersion>> {
    if transaction::pending(root).map_err(err)? {
        return Err("Finish move recovery before backup.".into());
    }
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(root).map_err(err)? {
        let entry = entry.map_err(err)?;
        if !vf::has_vault_extension(&entry.path())
            && entry.file_name() != INVENTORY
            && entry.file_name() != super::daily::FILE
        {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Invalid container name")?;
        if !allowed(&name) {
            return Err("Unsafe container name.".into());
        }
        let input = regular(&entry.path())?;
        let version =
            crate::win_security::file_version(&input).ok_or("Cannot track source file changes.")?;
        result.insert(name, version);
    }
    Ok(result)
}

fn transfer(src: &Path, dst: Option<&Path>, progress: &Progress) -> Result<(u64, Hash)> {
    let mut input = regular(src)?;
    let mut out = dst.map(File::create_new).transpose().map_err(err)?;
    let mut digest = Sha256::new();
    let mut buf = vec![0; 256 * 1024];
    let mut size = 0;
    loop {
        progress.check()?;
        let n = input.read(&mut buf).map_err(err)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
        if let Some(output) = out.as_mut() {
            output.write_all(&buf[..n]).map_err(err)?;
        }
        size += n as u64;
        progress.advance(n);
    }
    if let Some(output) = out {
        output.sync_all().map_err(err)?;
    }
    Ok((size, digest.finalize().into()))
}

fn check_container(path: &Path, key: &MasterKey, progress: &Progress) -> Result<()> {
    let mut file = regular(path)?;
    let (meta, _) = vf::inspect_structure(key, &mut file).map_err(err)?;
    if !meta.is_expired(now()?) {
        file.rewind().map_err(err)?;
        vf::decrypt_stream(key, file, |bytes| {
            progress.check().map_err(io::Error::other)?;
            io::sink().write_all(bytes)?;
            Ok(())
        })
        .map_err(err)?;
    }
    Ok(())
}

fn space(parent: &Path, bytes: u64) -> Result<()> {
    if Space::query(parent).map_err(err)?.available < bytes {
        return Err("Not enough space on the selected volume.".into());
    }
    Ok(())
}

// The random, newly created staging directory is the only cleanup target.
// Never merge into an existing vault or reuse an interrupted generation.
fn staged<T>(
    parent: &Path,
    publish: Option<&Path>,
    work: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    if parent.join(MANIFEST).try_exists().map_err(err)? {
        return Err("Choose a parent folder outside an existing snapshot.".into());
    }
    let stage = parent.join(format!(".cryptosneaker-{}.partial", unique()?));
    fs::create_dir(&stage).map_err(err)?;
    let result = work(&stage).and_then(|value| {
        if let Some(target) = publish {
            if target.try_exists().map_err(err)? {
                return Err("Destination exists.".into());
            }
            fs::rename(&stage, target).map_err(err)?;
        }
        Ok(value)
    });
    if publish.is_none() || result.is_err() {
        if !verified::plain_directory(&fs::symlink_metadata(&stage).map_err(err)?) {
            return Err("Staging directory changed. Cleanup stopped.".into());
        }
        fs::remove_dir_all(&stage).map_err(|e| {
            format!(
                "Cannot remove temporary encrypted copy at {} ({e})",
                stage.display()
            )
        })?;
    }
    result
}

fn read_index(root: &Path, key: &MasterKey) -> Result<(Manifest, Hash)> {
    let raw = bounded(&root.join(MANIFEST), MAX_MANIFEST)?;
    let manifest: Manifest = unseal(&raw, key, INDEX_KEY)?;
    if manifest.version != 1 {
        return Err("Unsupported backup version.".into());
    }
    let config = bounded(&root.join(SETTINGS), 65536)?;
    if Hash::from(Sha256::digest(config)) != manifest.settings {
        return Err("Backup settings do not match the manifest.".into());
    }
    let mut names = BTreeSet::new();
    for item in &manifest.items {
        if !allowed(&item.name) || !names.insert(item.name.to_lowercase()) {
            return Err("Invalid or duplicate inventory entry.".into());
        }
    }
    let mut expected: BTreeSet<_> = (0..manifest.items.len()).map(payload).collect();
    for entry in fs::read_dir(root).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Invalid backup filename")?;
        if matches!(name.as_str(), SETTINGS | MANIFEST | RECEIPT) {
            continue;
        }
        if !expected.remove(&name) {
            return Err("Unexpected file in snapshot.".into());
        }
    }
    if !expected.is_empty() {
        return Err(format!(
            "Snapshot incomplete. Missing {} files.",
            expected.len()
        ));
    }
    Ok((manifest, Sha256::digest(raw).into()))
}

fn outside(parent: &Path, protected: &Path) -> Result<()> {
    let parent = parent.canonicalize().map_err(err)?;
    let protected = protected.canonicalize().map_err(err)?;
    if parent
        .ancestors()
        .any(|a| a.as_os_str().eq_ignore_ascii_case(protected.as_os_str()))
    {
        return Err("Choose a destination outside the vault and snapshot.".into());
    }
    Ok(())
}

fn check_item(path: &Path, item: &Item, key: &MasterKey, p: &Progress) -> Result<()> {
    if transfer(path, None, p)? != (item.size, item.hash) {
        return Err("Backup file failed checksum verification.".into());
    }
    if item.name == super::daily::FILE {
        super::daily::read_book(path, key)?;
    } else if item.name == INVENTORY {
        let inventory_key = crate::doctor::inventory_key(key).map_err(err)?;
        check_container(path, &inventory_key, p)?;
    } else {
        check_container(path, key, p)?;
    }
    Ok(())
}

fn create(
    root: &Path,
    parent: &Path,
    key: &MasterKey,
    config: &VaultConfig,
    p: &Progress,
) -> Result<String> {
    outside(parent, root)?;
    p.check()?;
    let before = source_files(root)?;
    let mut bytes = 65536u64;
    for name in before.keys() {
        p.check()?;
        bytes = bytes.saturating_add(fs::metadata(root.join(name)).map_err(err)?.len());
    }
    space(parent, bytes)?;
    let created = now()?;
    let target = parent.join(format!("CryptoSneaker-{created}-{}.csbackup", unique()?));
    staged(parent, Some(&target), |stage| {
        let settings_path = stage.join(SETTINGS);
        config.save(&settings_path).map_err(err)?;
        let settings = Sha256::digest(bounded(&settings_path, 65536)?).into();
        let mut items = Vec::new();
        for (i, name) in before.keys().enumerate() {
            let (size, hash) = transfer(&root.join(name), Some(&stage.join(payload(i))), p)?;
            items.push(Item {
                name: name.clone(),
                size,
                hash,
            });
        }
        seal(
            &stage.join(MANIFEST),
            key,
            INDEX_KEY,
            &Manifest {
                version: 1,
                created,
                settings,
                items,
            },
        )?;
        let (index, _) = read_index(stage, key)?;
        for (i, item) in index.items.iter().enumerate() {
            check_item(&stage.join(payload(i)), item, key, p)?;
        }
        if before != source_files(root)? {
            return Err("Source changed during backup. Retry.".into());
        }
        p.check()
    })?;
    Ok(format!("Verified backup saved to {}", target.display()))
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Verify,
    Test,
    Restore,
}

fn last_test(root: &Path, key: &MasterKey, manifest: Hash) -> Result<String> {
    let path = root.join(RECEIPT);
    if !path.try_exists().map_err(err)? {
        return Ok("never".into());
    }
    let receipt: Receipt = unseal(&bounded(&path, 65536)?, key, TEST_KEY)?;
    if manifest != receipt.manifest {
        return Err("Test record belongs to another backup.".into());
    }
    Ok(super::format_timestamp(receipt.time))
}

fn recover(
    root: &Path,
    live: &Path,
    parent: &Path,
    action: Action,
    auth: &Credentials,
    p: &Progress,
) -> Result<String> {
    p.check()?;
    let settings = root.join(SETTINGS);
    let _guard = regular(&settings)?;
    let key = auth.unlock(&settings)?;
    let (index, manifest) = read_index(root, &key)?;
    let summary = format!(
        "Snapshot from {} ({} files)",
        super::format_timestamp(index.created),
        index.items.len()
    );
    if action == Action::Verify {
        for (i, item) in index.items.iter().enumerate() {
            check_item(&root.join(payload(i)), item, &key, p)?;
        }
        let date = last_test(root, &key, manifest).unwrap_or_else(|_| "invalid test record".into());
        return Ok(format!(
            "{summary} verified. Last successful test recovery — {date}"
        ));
    }
    outside(parent, root)?;
    outside(parent, live)?;
    if action == Action::Test {
        outside(root, live)?;
    }
    space(
        parent,
        index
            .items
            .iter()
            .fold(65536u64, |sum, item| sum.saturating_add(item.size)),
    )?;
    let target = parent.join(format!("Restored-{}-{}", index.created, unique()?));
    staged(
        parent,
        (action == Action::Restore).then_some(target.as_path()),
        |stage| {
            let config = stage.join(VAULT_CONFIG_FILE);
            transfer(&settings, Some(&config), p)?;
            if Hash::from(Sha256::digest(bounded(&config, 65536)?)) != index.settings {
                return Err("Restored configuration is corrupt.".into());
            }
            for (i, item) in index.items.iter().enumerate() {
                let dest = stage.join(&item.name);
                if transfer(&root.join(payload(i)), Some(&dest), p)? != (item.size, item.hash) {
                    return Err("Damaged backup file.".into());
                }
                check_item(&dest, item, &key, p)?;
            }
            p.check()
        },
    )?;
    if action == Action::Restore {
        return Ok(format!("{summary} restored. Open CryptoSneaker.exe \"{}\" with the credentials from this snapshot.",target.display()));
    }
    let time = now()?;
    if last_test(root, &key, manifest).is_err()
        || seal(
            &root.join(RECEIPT),
            &key,
            TEST_KEY,
            &Receipt { manifest, time },
        )
        .is_err()
    {
        return Ok(format!(
            "{summary} passed test recovery. Could not save the test date on this medium."
        ));
    }
    Ok(format!(
        "{summary} passed test recovery at {}.",
        super::format_timestamp(time)
    ))
}

#[derive(Default)]
pub(crate) struct BackupUi {
    pub(crate) open: bool,
    pub(super) message: String,
    snapshot: Option<PathBuf>,
    auth: Credentials,
}

impl super::CryptoSneakerApp {
    pub(crate) fn backup_panel(&mut self, ui: &mut egui::Ui) {
        use super::jobs::Output;
        use rfd::FileDialog;
        ui.heading("Backup & Restore");
        if ui.button("Back").clicked() {
            self.backups = BackupUi::default();
            return;
        }
        let live = self.vault_dir.clone();
        ui.label("The wrapped keys in .vault-config.json are essential. Each snapshot includes these settings. Store the recovery code and any keyfile separately.");
        if let (Some(key), Some(config)) = (&self.master_key, &self.config) {
            if ui.button("Create backup on another drive…").clicked() {
                if let Some(parent) = FileDialog::new().pick_folder() {
                    let key = key.clone();
                    let config = config.clone();
                    self.begin_job("Creating and checking backup", 0, move |p| {
                        create(&live, &parent, &key, &config, p).map(Output::Message)
                    });
                    return;
                }
            }
        } else {
            ui.label("Unlock your vault to create a backup.");
        }
        ui.separator();
        let state = &mut self.backups;
        if ui.button("Choose a .csbackup folder…").clicked() {
            if let Some(path) = FileDialog::new().pick_folder() {
                state.snapshot = Some(path);
                state.auth = Credentials::default();
                state.message.clear();
            }
        }
        if let Some(root) = state.snapshot.clone() {
            ui.label(root.display().to_string());
            let auth = &mut state.auth;
            if ui
                .checkbox(&mut auth.recovery, "Use recovery code")
                .changed()
            {
                *auth = Credentials {
                    recovery: auth.recovery,
                    ..Default::default()
                };
            }
            ui.label(if auth.recovery {
                "Recovery code"
            } else {
                "Snapshot password"
            });
            ui.add(egui::TextEdit::singleline(&mut *auth.secret).password(true));
            if !auth.recovery {
                ui.label("Authenticator code (if enabled)");
                ui.add(egui::TextEdit::singleline(&mut *auth.totp).password(true));
                if auth.keyfile.is_some() {
                    if ui.button("Remove keyfile").clicked() {
                        auth.keyfile = None;
                    }
                } else if ui.button("Select keyfile (if required)…").clicked() {
                    if let Some(path) = FileDialog::new().pick_file() {
                        match Keyfile::read_from_file(&path) {
                            Ok(file) => auth.keyfile = Some(file),
                            Err(e) => state.message = err(e),
                        }
                    }
                }
            }
            ui.label("Verify shows the last test date. Test Recovery uses temporary storage and saves a dated record on the backup medium. Restore creates a new folder.");
            let mut action = None;
            ui.horizontal_wrapped(|ui| {
                for (a, label) in [
                    (Action::Verify, "Verify"),
                    (Action::Test, "Test Recovery"),
                    (Action::Restore, "Restore to…"),
                ] {
                    if ui.button(label).clicked() {
                        action = Some(a);
                    }
                }
            });
            if let Some(action) = action {
                let parent = if action == Action::Restore {
                    let Some(dir) = FileDialog::new().pick_folder() else {
                        return;
                    };
                    dir
                } else {
                    std::env::temp_dir()
                };
                let credentials = std::mem::take(auth);
                self.begin_job("Checking backup and recovery", 0, move |p| {
                    recover(&root, &live, &parent, action, &credentials, p).map(Output::Message)
                });
                return;
            }
        }
        ui.label(&state.message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::VaultSetup, crypto::KdfParams};
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn only(dir: &Path) -> PathBuf {
        let mut entries = fs::read_dir(dir).unwrap();
        let path = entries.next().unwrap().unwrap().path();
        assert!(entries.next().is_none());
        path
    }

    #[test]
    fn offline_recovery_round_trip() {
        let base = Temp(std::env::temp_dir().join(unique().unwrap()));
        let live = base.0.join("live");
        let media = base.0.join("media");
        let out = base.0.join("restore");
        for dir in [&live, &media, &out] {
            fs::create_dir_all(dir).unwrap();
        }
        let pass = Credentials {
            secret: Zeroizing::new(unique().unwrap()),
            ..Default::default()
        };
        let setup = VaultSetup::new_with_totp(
            pass.secret.as_bytes(),
            KdfParams::new(1024, 1, 1).unwrap(),
            None,
            false,
        )
        .unwrap();
        let code = Credentials {
            secret: Zeroizing::new(setup.recovery_code().as_str().to_owned()),
            recovery: true,
            ..Default::default()
        };
        setup.save_to_dir(&live).unwrap();
        let config = VaultConfig::load_from_dir(&live).unwrap();
        let key = pass.unlock(&live.join(VAULT_CONFIG_FILE)).unwrap();
        use crate::app::daily;
        let mut book = daily::Book::default();
        book.favorites.insert("example.bin".into());
        seal(&live.join(daily::FILE), &key, daily::LABEL, &book).unwrap();
        let data = vec![42; 2_100_000];
        let meta = VaultMetadata::new(
            "example.bin",
            data.len() as u64,
            now().unwrap(),
            "application/octet-stream",
        )
        .unwrap();
        let file = live.join("example.vault");
        fs::write(&file, vf::encrypt_bytes(&key, &data, &meta).unwrap()).unwrap();
        fs::write(live.join("private.key"), b"excluded").unwrap();
        let progress = Progress::default();
        assert!(create(&live, &live, &key, &config, &progress).is_err());
        create(&live, &media, &key, &config, &progress).unwrap();
        let snapshot = only(&media);
        assert!(create(&live, &snapshot, &key, &config, &progress).is_err());
        let cancelled = Progress::default();
        cancelled.cancel();
        let aborted = out.join("aborted");
        let result = staged(&out, Some(&aborted), |dir| {
            transfer(&file, Some(&dir.join("partial")), &cancelled)
        });
        assert!(result.is_err());
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&snapshot).unwrap().count(), 4);
        fs::rename(&file, live.join("second.vault")).unwrap();
        create(&live, &media, &key, &config, &progress).unwrap();
        assert_eq!(fs::read_dir(&media).unwrap().count(), 2);
        let run =
            |action, auth: &Credentials| recover(&snapshot, &live, &out, action, auth, &progress);
        assert!(run(Action::Verify, &pass).unwrap().contains("never"));
        let before = source_files(&live).unwrap();
        run(Action::Test, &code).unwrap();
        assert!(source_files(&live).unwrap() == before);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        let (_, hash) = read_index(&snapshot, &key).unwrap();
        let date = last_test(&snapshot, &key, hash).unwrap();
        assert_ne!(date, "never");
        assert!(last_test(&snapshot, &key, [0; 32]).is_err());
        assert!(run(Action::Verify, &pass).unwrap().contains(&date));
        fs::rename(&live, base.0.join("unavailable")).unwrap();
        fs::create_dir(&live).unwrap();
        assert!(run(Action::Restore, &Credentials::default()).is_err());
        run(Action::Restore, &code).unwrap();
        let restored = only(&out);
        let restored_key = pass.unlock(&restored.join(VAULT_CONFIG_FILE)).unwrap();
        assert_eq!(
            daily::read_book(&restored.join(daily::FILE), &restored_key)
                .unwrap()
                .favorites,
            book.favorites
        );
        let bytes = fs::read(restored.join("example.vault")).unwrap();
        assert_eq!(
            vf::decrypt_bytes(&restored_key, &bytes)
                .unwrap()
                .plaintext(),
            data
        );
        assert!(!restored.join("private.key").exists());
        fs::write(snapshot.join(payload(0)), b"damaged").unwrap();
        assert!(run(Action::Restore, &pass).is_err());
        assert_eq!(only(&out), restored);
        fs::remove_file(snapshot.join(payload(0))).unwrap();
        assert!(run(Action::Verify, &pass).is_err());
        fs::remove_file(snapshot.join(SETTINGS)).unwrap();
        assert!(run(Action::Test, &code).is_err());
    }
}
