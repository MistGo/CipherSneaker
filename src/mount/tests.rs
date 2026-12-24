use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::MasterKey;
use crate::vault_format::decrypt_file;

use super::*;

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);
/// Native WinFsp tests share process-wide WinFsp globals and must not mount
/// concurrently with each other.
static NATIVE_MOUNT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ciphersneaker-mount-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test vault dir");
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn master_key() -> Arc<MasterKey> {
    Arc::new(MasterKey::from_bytes([0x5a; 32]))
}

fn open_vault(directory: &TestDir) -> Arc<VaultFs> {
    VaultFs::open_with_delay(master_key(), &directory.path, Duration::from_secs(3600))
        .expect("open vault fs")
}

#[test]
fn create_read_write_flush_and_reload_roundtrip() {
    let directory = TestDir::new("roundtrip");
    let fs = open_vault(&directory);
    let root = fs.root_id();
    assert!(fs.list_dir(root).unwrap().is_empty());

    let _docs = fs.create("Docs", true).unwrap();
    let note = fs.create("Docs\\note.txt", false).unwrap();
    assert_eq!(fs.attr(note).unwrap().relative_path, "Docs/note.txt");
    assert_eq!(fs.attr(note).unwrap().size, 0);
    // Empty file container exists immediately on disk.
    assert_eq!(fs.dirty_count(), 0);
    let initial_files = fs::read_dir(&directory.path).unwrap().count();
    assert_eq!(initial_files, 2);

    let written = fs.write(note, Some(0), b"hello world", false).unwrap();
    assert_eq!(written, 11);
    assert_eq!(fs.dirty_count(), 1);
    assert_eq!(fs.read(note, 0, 100).unwrap().as_slice(), b"hello world");
    assert_eq!(fs.read(note, 6, 5).unwrap().as_slice(), b"world");
    assert!(fs.read(note, 100, 10).unwrap().is_empty());

    // Append and sparse extend.
    assert_eq!(fs.write(note, None, b"!", false).unwrap(), 1);
    assert_eq!(fs.write(note, Some(15), b"x", false).unwrap(), 1);
    assert_eq!(fs.read(note, 12, 4).unwrap().as_slice(), b"\0\0\0x");

    // Truncate.
    fs.set_len(note, 4).unwrap();
    assert_eq!(fs.read(note, 0, 100).unwrap().as_slice(), b"hell");
    // Constrained write may not extend.
    fs.set_len(note, 11).unwrap();
    assert_eq!(fs.write(note, Some(9), b"longer", true).unwrap(), 2);
    assert_eq!(
        fs.read(note, 0, 100).unwrap().as_slice(),
        b"hell\0\0\0\0\0lo"
    );

    fs.flush_all().unwrap();
    assert_eq!(fs.dirty_count(), 0);
    assert_eq!(fs::read_dir(&directory.path).unwrap().count(), 2);

    // Reopen from disk and verify paths and contents.
    let reloaded = open_vault(&directory);
    let docs2 = reloaded.lookup("/Docs").unwrap();
    assert!(reloaded.attr(docs2).unwrap().is_directory);
    let note2 = reloaded.lookup("\\Docs\\note.txt").unwrap();
    assert_eq!(reloaded.attr(note2).unwrap().size, 11);
    assert_eq!(reloaded.attr(note2).unwrap().id, note);
    assert_eq!(
        reloaded.read(note2, 0, 100).unwrap().as_slice(),
        b"hell\0\0\0\0\0lo"
    );
    // Root-level children listing.
    let children = reloaded.list_dir(reloaded.root_id()).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].name, "Docs");
    let inner = reloaded.list_dir(docs2).unwrap();
    assert_eq!(inner.len(), 1);
    assert_eq!(inner[0].name, "note.txt");

    // The on-disk container decrypts with the original master key and has hash
    // and compression footer integrity.
    let mut vault_files = Vec::new();
    for entry in fs::read_dir(&directory.path).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("vault") {
            vault_files.push(path);
        }
    }
    assert_eq!(vault_files.len(), 2);
    let note_meta = vault_files
        .iter()
        .find_map(|path| {
            let meta = vault_format::read_metadata_from_file(&reloaded.master_key, path).ok()?;
            (meta.relative_path_str() == "Docs/note.txt").then(|| (path.clone(), meta))
        })
        .expect("note container");
    let decrypted = decrypt_file(&reloaded.master_key, &note_meta.0).unwrap();
    assert_eq!(decrypted.plaintext(), b"hell\0\0\0\0\0lo");
}

#[test]
fn flush_due_honors_debounce_delay() {
    let directory = TestDir::new("debounce");
    let fs =
        VaultFs::open_with_delay(master_key(), &directory.path, Duration::from_millis(50)).unwrap();
    let file = fs.create("a.txt", false).unwrap();
    fs.write(file, Some(0), b"data", false).unwrap();
    assert_eq!(fs.dirty_count(), 1);
    assert_eq!(fs.flush_due(Instant::now()).unwrap(), 0);
    assert_eq!(fs.dirty_count(), 1);
    std::thread::sleep(Duration::from_millis(70));
    assert_eq!(fs.flush_due(Instant::now()).unwrap(), 1);
    assert_eq!(fs.dirty_count(), 0);
}

#[test]
fn rename_file_and_directory_subtree_roundtrip() {
    let directory = TestDir::new("rename");
    let fs = open_vault(&directory);
    let file = fs.create("old.txt", false).unwrap();
    fs.write(file, Some(0), b"content", false).unwrap();

    // Rename file into a new nested directory.
    fs.create("Moved", true).unwrap();
    fs.rename(file, "Moved/new.txt", false).unwrap();
    assert_eq!(fs.attr(file).unwrap().relative_path, "Moved/new.txt");
    assert_eq!(fs.lookup("old.txt").unwrap_err().to_string(), "not found");
    assert_eq!(fs.lookup("Moved/new.txt").unwrap(), file);
    assert_eq!(fs.read(file, 0, 100).unwrap().as_slice(), b"content");
    assert_eq!(fs.dirty_count(), 0);

    // Directory tree rename: Tree -> Archived/Tree.
    let tree = fs.create("Tree", true).unwrap();
    fs.create("Tree/Empty", true).unwrap();
    fs.create("Tree/sub", true).unwrap();
    let inside = fs.create("Tree/sub/file.bin", false).unwrap();
    fs.write(inside, Some(0), b"binary", false).unwrap();
    fs.flush_all().unwrap();
    fs.create("Archived", true).unwrap();
    fs.rename(tree, "Archived/Tree", true).unwrap();
    assert_eq!(fs.attr(tree).unwrap().relative_path, "Archived/Tree");
    assert_eq!(fs.lookup("Archived/Tree/sub/file.bin").unwrap(), inside);
    assert_eq!(
        fs.attr(inside).unwrap().relative_path,
        "Archived/Tree/sub/file.bin"
    );
    assert!(fs.lookup("Tree").is_err());
    assert!(fs.lookup("Tree/sub/file.bin").is_err());
    assert!(fs.lookup("Archived/Tree/Empty").is_ok());
    assert_eq!(fs.read(inside, 0, 100).unwrap().as_slice(), b"binary");

    // Rename collision without replace is rejected; replace succeeds.
    let other = fs.create("target.txt", false).unwrap();
    fs.write(other, Some(0), b"first", false).unwrap();
    let second = fs.create("second.txt", false).unwrap();
    fs.write(second, Some(0), b"second", false).unwrap();
    assert!(matches!(
        fs.rename(second, "target.txt", false),
        Err(MountError::AlreadyExists)
    ));
    fs.rename(second, "target.txt", true).unwrap();
    let target = fs.lookup("target.txt").unwrap();
    assert_eq!(target, second);
    assert_eq!(fs.read(target, 0, 100).unwrap().as_slice(), b"second");
    assert!(fs.lookup("second.txt").is_err());
    let _ = other;

    fs.flush_all().unwrap();
    // Reload and verify the renamed subtree persisted with updated metadata.
    let reloaded = open_vault(&directory);
    let reloaded_inside = reloaded.lookup("Archived/Tree/sub/file.bin").unwrap();
    assert_eq!(
        reloaded.read(reloaded_inside, 0, 100).unwrap().as_slice(),
        b"binary"
    );
    assert!(reloaded.lookup("Archived/Tree/Empty").is_ok());
    assert_eq!(
        reloaded.lookup("target.txt").unwrap().to_string(),
        reloaded.lookup("target.txt").unwrap().to_string()
    );
    let old_paths = ["old.txt", "Moved/new.txt"];
    // Moved/new.txt is expected to exist.
    assert!(reloaded.lookup(old_paths[0]).is_err());
    assert!(reloaded.lookup(old_paths[1]).is_ok());
}

#[test]
fn delete_rules_and_best_effort_wipes() {
    let directory = TestDir::new("delete");
    let fs = open_vault(&directory);
    let dir = fs.create("Dir", true).unwrap();
    let file = fs.create("Dir/file.txt", false).unwrap();
    fs.write(file, Some(0), b"secret", false).unwrap();
    fs.flush_all().unwrap();

    assert!(matches!(
        fs.can_delete(dir),
        Err(MountError::DirectoryNotEmpty)
    ));
    assert!(matches!(fs.delete(dir), Err(MountError::DirectoryNotEmpty)));
    assert!(matches!(
        fs.delete(fs.root_id()),
        Err(MountError::DirectoryNotEmpty)
    ));

    let disk_file = fs.attr(file).unwrap();
    assert_eq!(disk_file.relative_path, "Dir/file.txt");
    fs.delete(file).unwrap();
    assert!(fs.attr(file).is_err());
    assert!(matches!(fs.read(file, 0, 1), Err(MountError::NotFound)));
    assert!(fs.lookup("Dir/file.txt").is_err());
    fs.delete(dir).unwrap();
    assert!(fs.list_dir(fs.root_id()).unwrap().is_empty());

    // Deleted containers are unlinked from the vault directory.
    let remaining = fs::read_dir(&directory.path).unwrap().count();
    assert_eq!(remaining, 0);
}

#[test]
fn paths_are_windows_safe_and_case_insensitive() {
    let directory = TestDir::new("paths");
    let fs = open_vault(&directory);
    let dir = fs.create("Docs", true).unwrap();
    let file = fs.create("Docs/Readme.TXT", false).unwrap();
    assert_eq!(fs.lookup("docs/readme.txt").unwrap(), file);
    assert_eq!(fs.lookup("/DOCS/README.TXT").unwrap(), file);
    assert_eq!(fs.lookup("\\Docs\\Readme.TXT").unwrap(), file);
    assert_eq!(fs.lookup("").unwrap(), fs.root_id());
    assert_eq!(fs.lookup("/").unwrap(), fs.root_id());
    assert_eq!(fs.lookup("docs").unwrap(), dir);
    for invalid in ["..", "Docs/../x", "Docs/./x", "a:b", "bad\0name"] {
        assert!(matches!(fs.lookup(invalid), Err(MountError::InvalidPath)));
    }
    assert!(matches!(
        fs.create("CON.txt", false),
        Err(MountError::InvalidPath | MountError::Vault(_))
    ));
    assert!(matches!(
        fs.create("Docs/Readme.TXT", false),
        Err(MountError::AlreadyExists)
    ));
    assert!(matches!(
        fs.create("Docs/Readme.TXT/child", false),
        Err(MountError::NotDirectory)
    ));
    assert!(matches!(fs.list_dir(file), Err(MountError::NotDirectory)));
}

#[test]
fn large_sparse_file_and_lazy_range_reads() {
    let directory = TestDir::new("large");
    let fs = open_vault(&directory);
    let file = fs.create("big.bin", false).unwrap();
    // Write two blocks worth of patterned data plus tail, with a hole.
    let first: Vec<u8> = (0..70_000).map(|index| (index % 251) as u8).collect();
    fs.write(file, Some(0), &first, false).unwrap();
    fs.write(file, Some(140_000), b"tail", false).unwrap();
    let tail = fs.read(file, 130_000, 20_000).unwrap();
    assert_eq!(tail.len(), 10_004);
    assert!(tail[..10_000].iter().all(|&byte| byte == 0));
    assert_eq!(&tail[10_000..], b"tail");
    fs.flush_all().unwrap();

    let reloaded = open_vault(&directory);
    let rfile = reloaded.lookup("big.bin").unwrap();
    assert_eq!(reloaded.attr(rfile).unwrap().size, 140_004);
    assert_eq!(
        reloaded.read(rfile, 65_530, 20).unwrap().as_slice(),
        &first[65_530..65_550]
    );
    assert_eq!(
        reloaded.read(rfile, 139_998, 100).unwrap().as_slice(),
        b"\0\0tail"
    );
}

#[test]
fn vault_lock_rejects_second_mount_and_cleans_up() {
    let directory = TestDir::new("lock");
    {
        let _lock = VaultLock::acquire(&directory.path).unwrap();
        assert!(matches!(
            VaultLock::acquire(&directory.path),
            Err(MountError::Locked)
        ));
        assert!(directory.path.join(MOUNT_LOCK_FILE).is_file());
    }
    assert!(!directory.path.join(MOUNT_LOCK_FILE).exists());
    // Stale lock from a dead process is reclaimed.
    fs::write(directory.path.join(MOUNT_LOCK_FILE), "999999").unwrap();
    let _lock = VaultLock::acquire(&directory.path).unwrap();
    assert!(directory.path.join(MOUNT_LOCK_FILE).is_file());
}

#[test]
fn expired_entries_are_skipped_and_removed_on_open() {
    let directory = TestDir::new("expired");
    let master = master_key();
    let now = unix_timestamp_now().unwrap();
    let meta = VaultMetadata::new("old.txt", 3, now, "text/plain")
        .unwrap()
        .with_expires_at(now.saturating_sub(1))
        .unwrap();
    let container =
        encrypt_bytes_with_options(&master, b"old", &meta, EncryptOptions::default()).unwrap();
    let path = directory.path.join("expired.vault");
    write_atomic_container(&path, &container).unwrap();
    assert!(path.exists());

    let ro =
        VaultFs::open_mode(master.clone(), &directory.path, DEFAULT_FLUSH_DELAY, true).unwrap();
    assert!(ro.list_dir(ro.root_id()).unwrap().is_empty());
    assert!(path.exists());
    assert!(ro.create("file", false).is_err());
    let fs = VaultFs::open(master, &directory.path).unwrap();
    assert!(fs.list_dir(fs.root_id()).unwrap().is_empty());
    assert!(!path.exists());
}

#[test]
fn paths_are_case_insensitive_and_keep_canonical_parent_casing() {
    let directory = TestDir::new("case");
    let fs = open_vault(&directory);
    let work = fs.create("Work", true).unwrap();
    let note = fs.create("WORK/Note.TXT", false).unwrap();
    assert_eq!(fs.attr(note).unwrap().relative_path, "Work/Note.TXT");
    assert_eq!(fs.attr(work).unwrap().relative_path, "Work");
    assert_eq!(fs.list_dir(work).unwrap().len(), 1);
    assert_eq!(fs.lookup("work/note.txt").unwrap(), note);
    fs.write(note, None, b"case", false).unwrap();

    fs.rename(note, "WORK/RENAMED.txt", false).unwrap();
    assert_eq!(fs.attr(note).unwrap().relative_path, "Work/RENAMED.txt");
    assert_eq!(fs.lookup("WORK/renamed.TXT").unwrap(), note);
    assert_eq!(fs.list_dir(work).unwrap().len(), 1);
    assert!(matches!(
        fs.can_delete(work),
        Err(MountError::DirectoryNotEmpty)
    ));
    fs.rename(note, "Work/renamed.txt", false).unwrap();
    assert_eq!(fs.attr(note).unwrap().relative_path, "Work/renamed.txt");
    fs.delete(note).unwrap();
    fs.delete(work).unwrap();
}

#[test]
fn mounted_vault_real_drive_roundtrip_when_winfsp_is_available() {
    use std::io::{Read, Seek, SeekFrom, Write};

    let _native_guard = NATIVE_MOUNT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let directory = TestDir::new("winfsp-real");
    let mounted = match MountedVault::mount(master_key(), &directory.path) {
        Ok(mounted) => mounted,
        Err(MountError::WinFspMissing) => return,
        Err(error) => panic!("unexpected mount failure: {error}"),
    };
    assert!(mounted.info().winfsp);
    let drive = mounted.info().drive_path.clone();
    let root = PathBuf::from(format!("{drive}\\"));
    let mounted_dir = root.join("work");

    // Basic directory and file creation, read-back and append via the drive.
    fs::create_dir(&mounted_dir).expect("create directory on mounted drive");
    let hello_path = mounted_dir.join("hello.txt");
    fs::write(&hello_path, b"hello winfsp").expect("write small file");
    assert_eq!(fs::read(&hello_path).unwrap(), b"hello winfsp");
    {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&hello_path)
            .expect("open append");
        file.write_all(b" + more").expect("append data");
        file.flush().expect("flush append");
    }
    assert_eq!(fs::read(&hello_path).unwrap(), b"hello winfsp + more");
    assert_eq!(fs::metadata(&hello_path).unwrap().len(), 19);

    // Overwriting an existing file replaces its contents.
    fs::write(&hello_path, b"hello WINFSP extra").expect("overwrite existing file");
    assert_eq!(fs::read(&hello_path).unwrap(), b"hello WINFSP extra");
    assert_eq!(fs::metadata(&hello_path).unwrap().len(), 18);

    // Random-access overwrite in the middle, truncation and seek reads.
    {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&hello_path)
            .expect("open read/write");
        file.seek(SeekFrom::Start(6)).expect("seek middle");
        file.write_all(b"WINFSP").expect("overwrite middle");
        file.flush().expect("flush overwrite");
        file.set_len(12).expect("truncate file");
        file.seek(SeekFrom::Start(0)).expect("seek start");
        let mut contents = String::new();
        file.read_to_string(&mut contents).expect("read back");
        assert_eq!(contents, "hello WINFSP");
    }

    // Many entries force directory-listing pagination in the WinFsp adapter.
    let bulk = root.join("bulk");
    fs::create_dir(&bulk).expect("create bulk directory");
    for index in 0..120 {
        fs::write(bulk.join(format!("file_{index:03}.txt")), b"x").expect("write bulk file");
    }
    assert_eq!(fs::read_dir(&bulk).unwrap().count(), 120);
    fs::remove_dir_all(&bulk).expect("remove bulk directory");
    assert!(!bulk.exists());

    // Nested path creation, multi-block file and Unicode name.
    let nested = mounted_dir.join("sub");
    fs::create_dir(&nested).expect("create nested dir");
    let packet: Vec<u8> = (0..(3 * 1024 * 1024 + 123))
        .map(|index| (index % 251) as u8)
        .collect();
    let large_path = nested.join("packet.bin");
    fs::write(&large_path, &packet).expect("write multi-block file");
    assert_eq!(fs::read(&large_path).unwrap(), packet);
    let unicode_path = nested.join("заметка €.txt");
    fs::write(&unicode_path, "unicode текст").expect("write Unicode file");
    assert_eq!(fs::read_to_string(&unicode_path).unwrap(), "unicode текст");

    // Directory listing must contain all entries with expected metadata.
    let mut names: Vec<String> = fs::read_dir(&mounted_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["hello.txt", "sub"]);
    let sub_names: Vec<String> = fs::read_dir(&nested)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(sub_names.len(), 2);

    // Replacing rename (used by editors and Git for atomic file updates).
    let replace_source = mounted_dir.join("replace-source.txt");
    let replace_target = mounted_dir.join("replace-target.txt");
    fs::write(&replace_source, b"new content").expect("write replace source");
    fs::write(&replace_target, b"old content").expect("write replace target");
    fs::rename(&replace_source, &replace_target).expect("rename over existing file");
    assert!(!replace_source.exists());
    assert_eq!(fs::read(&replace_target).unwrap(), b"new content");
    fs::remove_file(&replace_target).expect("remove replace target");

    // A small Git workflow exercises atomic lock-file renames, branch
    // checkouts (file create/delete) and directory metadata on the drive.
    if std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        use std::process::Command;

        fn git(repo: &std::path::Path, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .current_dir(repo)
                .args(args)
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .expect("run git")
        }
        fn git_ok(repo: &std::path::Path, args: &[&str]) -> std::process::Output {
            let output = git(repo, args);
            assert!(
                output.status.success(),
                "git {args:?} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            output
        }

        let repo = root.join("git-repo");
        fs::create_dir(&repo).expect("create git repo dir on mounted drive");
        git_ok(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("README.md"), "hello from mounted drive\n").unwrap();
        git_ok(&repo, &["add", "README.md"]);
        git_ok(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "initial",
            ],
        );
        git_ok(&repo, &["checkout", "-q", "-b", "feature"]);
        fs::write(repo.join("feature.txt"), "feature branch\n").unwrap();
        git_ok(&repo, &["add", "feature.txt"]);
        git_ok(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "feature",
            ],
        );
        assert!(git_ok(&repo, &["status", "--porcelain"]).stdout.is_empty());
        git_ok(&repo, &["checkout", "-q", "main"]);
        assert!(repo.join("README.md").is_file());
        assert!(!repo.join("feature.txt").exists());
        git_ok(&repo, &["checkout", "-q", "feature"]);
        assert_eq!(
            fs::read_to_string(repo.join("feature.txt"))
                .unwrap()
                .replace("\r\n", "\n"),
            "feature branch\n"
        );
        fs::remove_dir_all(&repo).expect("remove git repo from mounted drive");
        assert!(!repo.exists());
    }

    // Rename a file and a directory, then delete entries.
    let renamed_path = mounted_dir.join("renamed.txt");
    fs::rename(&hello_path, &renamed_path).expect("rename file");
    assert!(!hello_path.exists());
    assert_eq!(fs::read_to_string(&renamed_path).unwrap(), "hello WINFSP");
    let moved_dir = root.join("moved");
    fs::rename(&nested, &moved_dir).expect("rename directory");
    assert!(!nested.exists());
    assert_eq!(
        fs::read(moved_dir.join("packet.bin")).unwrap().len(),
        packet.len()
    );

    // Deleting an entry and a non-empty directory behavior.
    fs::remove_file(moved_dir.join("заметка €.txt")).expect("delete unicode file");
    assert!(!moved_dir.join("заметка €.txt").exists());
    assert!(fs::remove_dir(&mounted_dir).is_err());
    assert!(mounted_dir.exists());
    assert_eq!(
        fs::read(root.join("WORK").join("RENAMED.TXT")).unwrap(),
        b"hello WINFSP"
    );

    // Keep the file data for verification after unmount. Wait longer than the
    // debounce interval and also ensure normal unmount flushes everything.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        fs::metadata(moved_dir.join("packet.bin")).unwrap().len(),
        packet.len() as u64
    );

    // A second mount of the same vault must be rejected while mounted.
    match MountedVault::mount(master_key(), &directory.path) {
        Err(MountError::Locked) => {}
        Err(other) => panic!("unexpected second mount error: {other}"),
        Ok(_) => panic!("second mount unexpectedly succeeded"),
    }

    mounted
        .normal_unmount()
        .expect("normal unmount flushes and cleans up");
    assert!(!PathBuf::from(format!("{drive}\\")).exists());
    assert!(!directory.path.join(MOUNT_LOCK_FILE).exists());

    // Containers must exist on disk and decrypt to the final data.
    let mut recovered = std::collections::BTreeMap::new();
    for entry in fs::read_dir(&directory.path).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|value| value.to_str()) == Some("vault") {
            let metadata = crate::vault_format::read_metadata_from_file(&master_key(), &path)
                .expect("read container metadata");
            recovered.insert(metadata.relative_path_str().to_owned(), path);
        }
    }
    assert!(recovered.contains_key("work/renamed.txt"));
    assert!(recovered.contains_key("moved/packet.bin"));
    assert!(!recovered.contains_key("moved/заметка €.txt"));
    assert!(!recovered.contains_key("work/hello.txt"));
    let decrypted = decrypt_file(&master_key(), &recovered["work/renamed.txt"]).unwrap();
    assert_eq!(decrypted.plaintext(), b"hello WINFSP");
    let decrypted = decrypt_file(&master_key(), &recovered["moved/packet.bin"]).unwrap();
    assert_eq!(decrypted.plaintext(), packet.as_slice());

    // Remount and verify reading persisted data through the drive again.
    let mounted = MountedVault::mount(master_key(), &directory.path).expect("remount vault");
    let drive = mounted.info().drive_path.clone();
    let root = PathBuf::from(format!("{drive}\\"));
    assert_eq!(
        fs::read(root.join("moved").join("packet.bin")).unwrap(),
        packet
    );
    assert_eq!(
        fs::read_to_string(root.join("work").join("renamed.txt")).unwrap(),
        "hello WINFSP"
    );
    fs::remove_dir_all(root.join("moved")).expect("remove tree from mounted drive");
    assert!(!root.join("moved").exists());

    // Keep a file handle open across panic-lock unmount: the drive must
    // disappear immediately and further I/O must fail instead of continuing
    // with a wiped key/cache.
    let mut open_handle = fs::File::open(root.join("work").join("renamed.txt"))
        .expect("open handle before force unmount");
    mounted.force_unmount();
    assert!(!PathBuf::from(format!("{drive}\\")).exists());
    assert!(!directory.path.join(MOUNT_LOCK_FILE).exists());
    let mut after_unmount = String::new();
    assert!(
        open_handle.read_to_string(&mut after_unmount).is_err(),
        "I/O succeeded after force unmount: {after_unmount:?}"
    );
    drop(open_handle);
}

#[test]
fn mounted_vault_mount_either_mounts_or_cleans_up_when_winfsp_is_missing() {
    let _native_guard = NATIVE_MOUNT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let directory = TestDir::new("mounted-vault");
    let fs = open_vault(&directory);
    let file = fs.create("note.txt", false).unwrap();
    fs.write(file, Some(0), b"mount test", false).unwrap();
    fs.flush_all().unwrap();
    match MountedVault::mount(master_key(), &directory.path) {
        Ok(mounted) => {
            assert!(mounted.info().winfsp);
            assert!(mounted.info().drive_path.ends_with(':'));
            assert_eq!(mounted.fs().lookup("note.txt").unwrap(), file);
            mounted.normal_unmount().unwrap();
            assert!(!directory.path.join(MOUNT_LOCK_FILE).exists());
        }
        Err(MountError::WinFspMissing) => {
            // Expected on machines without WinFsp. The lock must be released.
            assert!(!directory.path.join(MOUNT_LOCK_FILE).exists());
        }
        Err(other) => panic!("unexpected mount failure: {other}"),
    }
}

#[cfg(windows)]
#[test]
fn failed_replace_preserves_target_and_retry_commits() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = TestDir::new("failed-replace");
    let vault = open_vault(&dir);
    let old = vault.create("target", false).unwrap();
    let new = vault.create("new", false).unwrap();
    vault.write(old, Some(0), b"old", false).unwrap();
    vault.write(new, Some(0), b"new", false).unwrap();
    vault.flush_all().unwrap();
    let path = vault.lock_state().unwrap().nodes[&old]
        .disk_path
        .clone()
        .unwrap();
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    assert!(vault.rename(new, "target", true).is_err());
    assert_eq!(vault.lookup("target").unwrap(), old);
    assert_eq!(vault.lookup("new").unwrap(), new);
    assert_eq!(
        decrypt_file(&master_key(), &path).unwrap().plaintext(),
        b"old"
    );
    drop(guard);
    vault.rename(new, "target", true).unwrap();
    assert_eq!(
        decrypt_file(&master_key(), &path).unwrap().plaintext(),
        b"new"
    );
    let reopened = open_vault(&dir);
    assert!(reopened.lookup("new").is_err());
    assert_eq!(
        reopened
            .read(reopened.lookup("target").unwrap(), 0, 3)
            .unwrap()
            .as_slice(),
        b"new"
    );
}

#[cfg(windows)]
#[test]
fn stopped_session_can_retry_failed_flush_before_releasing_lock() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = TestDir::new("save-retry");
    let vault = open_vault(&dir);
    let id = vault.create("data", false).unwrap();
    vault.write(id, Some(0), b"old", false).unwrap();
    vault.flush_all().unwrap();
    let path = vault.lock_state().unwrap().nodes[&id]
        .disk_path
        .clone()
        .unwrap();
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    vault.write(id, Some(0), b"new", false).unwrap();
    let mut session = MountedVault {
        fs: vault,
        driver: None,
        worker: None,
        lock: Some(Arc::new(VaultLock::acquire(&dir.path).unwrap())),
        info: MountInfo {
            drive_path: String::new(),
            engine: "test",
            winfsp: false,
        },
        stopped: AtomicBool::new(false),
    };
    assert!(session.try_unmount().is_err());
    assert!(VaultLock::acquire(&dir.path).is_err());
    assert_eq!(session.fs().dirty_count(), 1);
    assert!(session.fs().last_error().is_some());
    drop(guard);
    session.try_unmount().unwrap();
    assert!(VaultLock::acquire(&dir.path).is_ok());
    assert_eq!(
        decrypt_file(&master_key(), &path).unwrap().plaintext(),
        b"new"
    );
}

#[test]
fn lock_and_release_flushes_pending_file_and_wipes_mount_state() {
    let dir = TestDir::new("lock-release");
    let vault = open_vault(&dir);
    let id = vault.create("pending.txt", false).unwrap();
    vault
        .write(id, Some(0), b"must survive lock", false)
        .unwrap();
    let fs_ref = Arc::downgrade(&vault);
    let key_ref = {
        let key = Arc::clone(&vault.master_key);
        Arc::downgrade(&key)
    };
    let lock = Arc::new(VaultLock::acquire(&dir.path).unwrap());
    let session = MountedVault::from_test_parts(vault, lock);

    session.lock_and_release().unwrap();

    assert!(fs_ref.upgrade().is_none());
    assert!(key_ref.upgrade().is_none());
    assert!(VaultLock::acquire(&dir.path).is_ok());
    let reopened = open_vault(&dir);
    let id = reopened.lookup("pending.txt").unwrap();
    assert_eq!(
        reopened.read(id, 0, 100).unwrap().as_slice(),
        b"must survive lock"
    );
}

#[cfg(windows)]
#[test]
fn lock_and_release_wipes_mount_and_reports_unsaved_files_after_flush_failure() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = TestDir::new("lock-release-failure");
    let vault = open_vault(&dir);
    let id = vault.create("data.txt", false).unwrap();
    vault.write(id, Some(0), b"old", false).unwrap();
    vault.flush_all().unwrap();
    let path = vault.lock_state().unwrap().nodes[&id]
        .disk_path
        .clone()
        .unwrap();
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    vault.write(id, Some(0), b"new", false).unwrap();
    assert_eq!(vault.dirty_count(), 1);
    let fs_ref = Arc::downgrade(&vault);
    let key_ref = {
        let key = Arc::clone(&vault.master_key);
        Arc::downgrade(&key)
    };
    let lock = Arc::new(VaultLock::acquire(&dir.path).unwrap());
    let session = MountedVault::from_test_parts(vault, lock);

    let failure = session
        .lock_and_release()
        .expect_err("flush must fail while another handle blocks replacement");

    assert_eq!(failure.unsaved_files, 1);
    assert!(!failure.error.to_string().is_empty());
    assert!(fs_ref.upgrade().is_none());
    assert!(key_ref.upgrade().is_none());
    assert!(VaultLock::acquire(&dir.path).is_ok());
    drop(guard);
    let reopened = open_vault(&dir);
    let id = reopened.lookup("data.txt").unwrap();
    assert_eq!(reopened.read(id, 0, 100).unwrap().as_slice(), b"old");
}

#[test]
fn interrupted_moves_recover_before_mount_at_every_publication_boundary() {
    // Two files and their directory. Simulate process loss after each write
    // and after each removal, including another restart after recovery.
    for step in 0..=6 {
        let dir = TestDir::new("recover-tree");
        let key = master_key();
        let make = |prefix: &str, i: usize| {
            let (meta, bytes) = if i == 0 {
                (VaultMetadata::directory(prefix, 1).unwrap(), Vec::new())
            } else {
                let leaf = format!("{i}.txt");
                (
                    VaultMetadata::new(&leaf, 1, 1, "text/plain")
                        .unwrap()
                        .with_relative_path(format!("{prefix}/{leaf}"))
                        .unwrap(),
                    vec![i as u8],
                )
            };
            vault_format::encrypt_bytes(&key, &bytes, &meta).unwrap()
        };
        let mut records = Vec::new();
        let mut paths = Vec::new();
        for i in 0..3 {
            let old = dir.path.join(format!("old{i}.vault"));
            let new = dir.path.join(format!("new{i}.vault"));
            fs::write(&old, make("old", i)).unwrap();
            let bytes = make("new", i);
            records.push(transaction::Record::new(Some(&old), &new, &bytes).unwrap());
            paths.push((old, new, bytes));
        }
        transaction::begin(&dir.path, &key, &records).unwrap();
        for (_, new, bytes) in paths.iter().take(step) {
            fs::write(new, bytes).unwrap();
        }
        for (old, _, _) in paths.iter().take(step.saturating_sub(3)) {
            fs::remove_file(old).unwrap();
        }
        let preview = crate::doctor::scan(&dir.path, &key, false, &Default::default()).unwrap();
        assert!(preview
            .issues
            .iter()
            .any(|issue| issue.contains("Interrupted move")));
        assert!(transaction::pending(&dir.path).unwrap());
        for _ in 0..2 {
            let vault = open_vault(&dir);
            let (kept, gone) = if step < 3 {
                ("old", "new")
            } else {
                ("new", "old")
            };
            assert!(vault.lookup(gone).is_err());
            for i in 1..3 {
                let id = vault.lookup(&format!("{kept}/{i}.txt")).unwrap();
                assert_eq!(vault.read(id, 0, 1).unwrap().as_slice(), &[i]);
            }
            assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 3);
        }
    }
}

#[test]
fn recovery_refuses_wrong_key_changed_files_and_torn_journal() {
    let dir = TestDir::new("move-conflict");
    let old = dir.path.join("old.vault");
    let new = dir.path.join("new.vault");
    fs::write(&old, b"original").unwrap();
    let record = transaction::Record::new(Some(&old), &new, b"expected").unwrap();
    transaction::begin(&dir.path, &master_key(), &[record]).unwrap();
    fs::write(&new, b"unexpected").unwrap();
    assert!(transaction::recover(&dir.path, &MasterKey::from_bytes([1; 32])).is_err());
    assert!(transaction::recover(&dir.path, &master_key()).is_err());
    assert_eq!(fs::read(&new).unwrap(), b"unexpected");
    fs::write(&new, b"expected").unwrap();
    fs::write(dir.path.join(".ciphersneaker-move"), b"torn").unwrap();
    assert!(transaction::recover(&dir.path, &master_key()).is_err());
    assert_eq!(fs::read(&old).unwrap(), b"original");
}

#[test]
fn doctor_distinguishes_payload_damage_and_missing_files_without_modification() {
    use crate::doctor::{scan, Progress};
    let dir = TestDir::new("doctor");
    let vault = open_vault(&dir);
    let id = vault.create("report.txt", false).unwrap();
    vault.write(id, Some(0), b"body", false).unwrap();
    vault.flush_all().unwrap();
    let file = vault.lock_state().unwrap().nodes[&id]
        .disk_path
        .clone()
        .unwrap();
    let run = |full| scan(&dir.path, &master_key(), full, &Progress::default()).unwrap();
    let report = run(true);
    assert_eq!(report.good, 1);
    assert!(report.previous.is_none());
    assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);
    report.save(&dir.path, &master_key()).unwrap();
    let mut bytes = fs::read(&file).unwrap();
    let header = u32::from_be_bytes(bytes[66..70].try_into().unwrap()) as usize;
    bytes[vault_format::FIXED_PREFIX_LEN + header + vault_format::BLOCK_RECORD_HEADER_LEN] ^= 1;
    fs::write(&file, &bytes).unwrap();
    let quick = run(false);
    assert_eq!(quick.good, 1);
    assert_eq!(quick.previous, Some(report.time()));
    assert!(!quick.can_save());
    let full = run(true);
    assert_eq!((full.good, full.invalid), (0, 1));
    assert!(!full.can_save());
    assert_eq!(fs::read(&file).unwrap(), bytes);
    bytes.pop();
    fs::write(&file, &bytes).unwrap();
    assert_eq!(run(false).invalid, 1);
    fs::remove_file(file).unwrap();
    assert_eq!(run(true).missing, 1);
    fs::write(dir.path.join(".ciphersneaker-inventory"), b"damaged").unwrap();
    assert_eq!(run(true).invalid, 1);
}

#[test]
fn doctor_reports_duplicates_expiry_and_cancellation() {
    use crate::doctor::{scan, Progress};
    let dir = TestDir::new("doctor-expiry");
    let key = master_key();
    for (i, name) in ["a.txt", "A.TXT", "old.txt"].iter().enumerate() {
        let mut meta = VaultMetadata::new(*name, 1, 1, "text/plain").unwrap();
        if i == 2 {
            meta = meta.with_expires_at(2).unwrap();
        }
        fs::write(
            dir.path.join(format!("{i}.vault")),
            vault_format::encrypt_bytes(&key, b"x", &meta).unwrap(),
        )
        .unwrap();
    }
    let progress = Progress::default();
    let report = scan(&dir.path, &key, true, &progress).unwrap();
    assert_eq!(
        (
            report.checked,
            report.good,
            report.expired,
            report.duplicates
        ),
        (3, 2, 1, 1)
    );
    assert!(!report.can_save());
    progress.cancel.store(true, Ordering::Relaxed);
    assert!(scan(&dir.path, &key, true, &progress).is_err());
    assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 3);
}

#[cfg(windows)]
#[test]
fn move_with_busy_source_finishes_cleanup_after_restart() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = TestDir::new("recover-busy");
    let vault = open_vault(&dir);
    let tree = vault.create("tree", true).unwrap();
    let file = vault.create("tree/a", false).unwrap();
    vault.write(file, Some(0), b"data", false).unwrap();
    vault.flush_all().unwrap();
    let old = vault.lock_state().unwrap().nodes[&file]
        .disk_path
        .clone()
        .unwrap();
    let busy = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&old)
        .unwrap();
    vault.rename(tree, "moved", false).unwrap();
    assert!(transaction::pending(&dir.path).unwrap());
    assert!(vault.last_error().is_some());
    assert!(vault.create("blocked", false).is_err());
    drop(vault);
    drop(busy);
    let reopened = open_vault(&dir);
    assert!(!old.exists());
    assert!(!transaction::pending(&dir.path).unwrap());
    assert!(reopened.lookup("tree").is_err());
    let id = reopened.lookup("moved/a").unwrap();
    assert_eq!(reopened.read(id, 0, 4).unwrap().as_slice(), b"data");
}

#[test]
fn doctor_groups_verified_content_and_measures_growth_without_exporting_names() {
    use crate::doctor::{scan, Progress};
    let dir = TestDir::new("stats");
    let key = master_key();
    let run = |full| scan(&dir.path, &key, full, &Progress::default()).unwrap();
    let marker = VaultMetadata::directory("private-folder", 1).unwrap();
    let encrypted = vault_format::encrypt_bytes(&key, &[], &marker).unwrap();
    let mut total = encrypted.len() as u64;
    fs::write(dir.path.join("folder.vault"), encrypted).unwrap();
    let mut savings = 0;
    for (index, byte) in [7, 7, 8].into_iter().enumerate() {
        let meta =
            VaultMetadata::new(format!("private-{index}.txt"), 100_000, 1, "text/plain").unwrap();
        let options = EncryptOptions {
            compress: index != 0,
            ..Default::default()
        };
        let (bytes, stats) =
            vault_format::encrypt_bytes_with_report(&key, &vec![byte; 100_000], &meta, options)
                .unwrap();
        total += bytes.len() as u64;
        savings += stats.saved_bytes;
        fs::write(dir.path.join(format!("opaque-{index}.vault")), bytes).unwrap();
    }
    let quick = run(false);
    assert!(quick.groups.is_empty());
    assert_eq!(quick.stats.compression_saved_bytes, savings);
    assert!(savings > 0);
    let mut r = run(true);
    assert_eq!((r.stats.files, r.stats.directories), (3, 1));
    assert_eq!(r.stats.original_bytes, 300_000);
    assert_eq!(r.stats.container_bytes, total);
    assert_eq!(r.stats.compression_saved_bytes, savings);
    assert_eq!(r.groups.len(), 1);
    assert_eq!(r.groups[0].size, 100_000);
    assert_eq!(
        r.groups[0]
            .names
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["private-0.txt", "private-1.txt"]
    );
    r.save(&dir.path, &key).unwrap();
    r.issues.push("sensitive diagnostic detail".into());
    let json = r.portable_json(Some(true));
    let output: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(output["duplicate_groups"], 1);
    assert_eq!(output["low_space"], true);
    assert_eq!(output["storage"]["original_bytes"], 300_000);
    for marker in [
        "private-",
        "opaque-",
        "sensitive",
        "folder.vault",
        "digest",
        "sha256",
    ] {
        assert!(!json.contains(marker));
    }
    let extra = dir.path.join("added.vault");
    let bytes = vault_format::encrypt_bytes(
        &key,
        &[],
        &VaultMetadata::new("empty", 0, 1, "text/plain").unwrap(),
    )
    .unwrap();
    fs::write(&extra, &bytes).unwrap();
    assert_eq!(
        run(false).stats.change_since_inventory,
        Some(bytes.len() as i128)
    );
    fs::remove_file(extra).unwrap();
    let removed = dir.path.join("opaque-1.vault");
    let len = removed.metadata().unwrap().len();
    fs::remove_file(removed).unwrap();
    let smaller = run(true);
    assert_eq!(smaller.stats.change_since_inventory, Some(-i128::from(len)));
    assert!(smaller.groups.is_empty());
}

#[test]
fn doctor_excludes_corrupt_copies_and_expired_files_from_duplicates() {
    use crate::doctor::{scan, Progress};
    let dir = TestDir::new("duplicate-filters");
    let key = master_key();
    for i in 0..3 {
        let mut meta = VaultMetadata::new(format!("file{i}"), 3, 1, "text/plain").unwrap();
        if i == 1 {
            meta = meta.with_expires_at(2).unwrap();
        }
        let mut bytes = vault_format::encrypt_bytes(&key, b"abc", &meta).unwrap();
        if i == 2 {
            let header = u32::from_be_bytes(bytes[66..70].try_into().unwrap()) as usize;
            bytes[vault_format::FIXED_PREFIX_LEN
                + header
                + vault_format::BLOCK_RECORD_HEADER_LEN] ^= 1;
        }
        fs::write(dir.path.join(format!("{i}.vault")), bytes).unwrap();
    }
    let r = scan(&dir.path, &key, true, &Progress::default()).unwrap();
    assert_eq!((r.good, r.invalid, r.expired, r.stats.files), (1, 1, 1, 1));
    assert!(r.groups.is_empty());
}

#[test]
fn read_only_drive_rejects_all_data_mutations() {
    let dir = TestDir::new("readonly");
    let fs = open_vault(&dir);
    let id = fs.create("a.txt", false).unwrap();
    fs.write(id, Some(0), b"original", false).unwrap();
    fs.flush_all().unwrap();
    drop(fs);
    let ro = VaultFs::open_mode(master_key(), &dir.path, DEFAULT_FLUSH_DELAY, true).unwrap();
    let id = ro.lookup("a.txt").unwrap();
    assert!(ro.create("folder", true).is_err());
    assert!(ro.write(id, Some(0), b"test", false).is_err());
    assert!(ro.set_len(id, 0).is_err());
    assert!(ro.can_delete(id).is_err());
    assert!(ro.delete(id).is_err());
    assert!(ro.rename(id, "b.txt", true).is_err());
    assert_eq!(ro.flush_all().unwrap(), 0);
    assert_eq!(&*ro.read(id, 0, 8).unwrap(), b"original");
}

#[cfg(windows)]
#[test]
fn native_read_only_drive_when_winfsp_available() {
    let _guard = NATIVE_MOUNT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = TestDir::new("native-ro");
    let fs = open_vault(&dir);
    let id = fs.create("example.txt", false).unwrap();
    fs.write(id, Some(0), b"original", false).unwrap();
    fs.flush_all().unwrap();
    drop(fs);
    let lock = Arc::new(VaultLock::acquire(&dir.path).unwrap());
    let mounted = match MountedVault::mount_locked(master_key(), &dir.path, lock, true) {
        Ok(m) => m,
        Err(MountError::WinFspMissing) => return,
        Err(e) => panic!("read-only mount failed: {e}"),
    };
    let root = PathBuf::from(format!("{}\\", mounted.info().drive_path));
    let path = root.join("example.txt");
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert!(fs::write(&path, b"replaced").is_err());
    assert!(fs::create_dir(root.join("new")).is_err());
    assert!(fs::remove_file(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"original");
    mounted.normal_unmount().unwrap();
}

#[test]
fn drive_history_survives_directory_moves_and_atomic_replacement() {
    let dir = TestDir::new("versions");
    let fs = open_vault(&dir);
    let folder = fs.create("Z", true).unwrap();
    let id = fs.create("Z/file", false).unwrap();
    let tmp = fs.create("a", false).unwrap();
    assert_eq!(fs.list_dir(fs.root_id()).unwrap()[0].name, "Z");
    fs.write(id, Some(0), b"one", false).unwrap();
    fs.flush_all().unwrap();
    fs.write(id, Some(0), b"two", false).unwrap();
    fs.flush_all().unwrap();
    fs.rename(folder, "Moved", false).unwrap();
    fs.write(tmp, Some(0), b"three", false).unwrap();
    fs.rename(tmp, "Moved/file", true).unwrap();
    let target = fs.lock_state().unwrap().nodes[&tmp]
        .disk_path
        .clone()
        .unwrap();
    drop(fs);
    let history = crate::versions::list(&target, &master_key()).unwrap();
    assert_eq!(history.len(), 2);
    crate::versions::restore(&target, &master_key(), &history[1]).unwrap();
    let value = decrypt_file(&master_key(), &target).unwrap();
    assert_eq!(value.metadata().relative_path_str(), "Moved/file");
    assert_eq!(value.plaintext(), b"one");
}
