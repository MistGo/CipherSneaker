# CryptoSneaker Roadmap (pre-1.0)

There are no released users yet. Until the first official stable release we may
change the format, the configuration schema and internal APIs freely. The
official stable release will declare the container format as **format version
1** and freeze it. Old pre-release test files do not need to stay readable.

## What we remove

- **Mandatory mouse entropy.** The OS CSPRNG (`OsRng`) already generates every
  key, salt and nonce. Mouse movement does not add cryptographic strength. If
  an entropy animation returns later, it must be optional.
- **Legacy container support.** No v1 raw stream and no v2 whole-file Zstd
  readers. The new block format replaces both.
- **Whole-file Zstandard compression and STREAM chunks.** They block random
  access and partial updates. Each block is compressed and encrypted on its
  own instead.
- **The WebDAV work-session mount.** The loopback WebDAV server, network drive
  mapping and its dependencies are removed. Mount Drive was rebuilt from
  scratch on the block format and a native WinFsp 2.x engine. *(done)*
- **Trimmed password fallback.** A password is tried once, as typed. The UI
  only warns about leading or trailing whitespace.
- **The mandatory multi-step setup ceremony in the core.** The library API
  exposes create, unlock, recover, change password and TOTP toggle. Polished UI
  comes later.

## What we improve

- **Block container format (pre-release, frozen as version 1 at release).**
  - Every file gets a random salt, random header nonce and random block nonce
    prefix.
  - The encrypted JSON header stores metadata and the original size.
  - The body is a sequence of independent encrypted blocks of 64 KiB plaintext.
    Each block has its own index, nonce and associated data, and is compressed
    only when compression makes it smaller.
  - An encrypted footer stores the block offset table for O(1) random range
    reads. The footer is authenticated together with the header and prefix.
  - Header, block and footer keys are separate HKDF-SHA256 subkeys derived from
    the vault master key and the file salt.
  - Reading a byte range authenticates only the blocks it needs. Truncation,
    reordering, appended data and cross-file splicing are rejected.
- **Cleaner split of configuration and runtime state.** Cryptographic vault
  settings stay in `.vault-config.json`; failed-attempt state is stored
  separately in `.vault-state.json` and is no longer rewritten with key
  material. *(done)* Attempt throttling remains a best-effort UI guard, not a
  defence against offline copying of settings.
- **Honest TOTP naming.** TOTP stays optional and can be toggled; it is a
  second step in the application, not a part of the key-encryption key.
  Recovery code bypasses it by design.
- **Simple password policy.** Minimum length, control-character rejection and
  visible warnings about outer whitespace and Caps Lock. No hidden retries.
- **Release pipeline.** One flow: test, build, seal, sign with Ed25519, publish
  checksums. The SHA-256 trailer is only a quick corruption check.
- **Leaner dependencies.** Removing the WebDAV stack drops `dav-server`,
  `hyper`, `tokio`, `bytes` and `futures-util`. `libloading` is kept only for
  the dynamic WinFsp loader, so the portable executable still starts when WinFsp
  is not installed.
- **Per-file cipher suite selection without an algorithm zoo.** Add an
  authenticated `suite_id` to each `.vault` file so the user can choose a suite
  per file (suite 1 = XChaCha20-Poly1305; AES-256-GCM only when needed;
  GOST only in a separate certified build). Separate HKDF labels per suite.
  Unknown suites, unauthenticated modes and homemade cascades are rejected.
  *(suite_id 1, prefix binding, per-suite HKDF labels and EncryptOptions are
  implemented; additional suites are not implemented yet.)*
  See [RESEARCH.md](RESEARCH.md) for standards, drafts and books to track.
- **CI and module structure.** GitHub Actions on Windows and smaller modules
  for config, unlock, recovery, TOTP and the block container.

## What we keep (security invariants)

- Argon2id password stretching with fresh salts and validated parameters.
- Independent password and recovery wraps of the random vault master key.
- AEAD for header, blocks and footer, with associated data binding them to the
  prefix and encrypted header.
- Exact original-size checks, block index checks, canonical block lengths and
  decompression limits.
- Zeroization of keys and plaintext buffers; no secrets in `Debug` output.
- Atomic writes through a temporary file, `sync_all` and rename.
- Key lock order: stop I/O and wipe caches before the master key is dropped.
- Safe original-name, MIME and size validation.

## Backend feature ideas (recorded, to schedule)

These were requested after the cleanup started. All of them fit the block
format and can land before the 1.0 freeze.

1. **Directory trees.** Dropping a directory imports every file recursively and
   preserves its relative virtual path inside encrypted metadata. The explorer
   can later draw a tree. Empty directories need explicit directory entries
   (or a small encrypted manifest); plain per-file paths would drop them.
   Physical `.vault` files stay in one flat directory so folder names do not
   leak to disk. *(Implemented: `relative_path`/`is_directory` metadata,
   directory markers, recursive folder import/export, prefix-based deletion and
   a collapsible tree UI that starts collapsed; the internal editor edits UTF-8
   text by content, regardless of extension.)*
2. **Per-file TTL / expiry date.** Optional `expires_at` (Unix seconds) in the
   authenticated metadata. After expiry the file is denied by decrypt, viewer
   and export, and best-effort securely deleted during unlock/refresh/access.
   Honest limits: nothing runs while the application is closed, old backups
   keep ciphertext, and moving the system clock back can bypass time checks.
   Useful for temporary notes/secrets; low priority but cheap once metadata
   changes. *(Implemented: `expires_at` metadata, import TTL in days, expired
   entry rejection and app purge/auto-close.)*
3. **Plaintext SHA-256 verification on export.** Store the SHA-256 of the
   original plaintext in the authenticated container (in the encrypted footer
   so streaming writers do not need a second pass over the input). AEAD already
   authenticates every block; the hash is an explicit end-to-end check of the
   written file during export/viewer open and reports a clear mismatch if an
   implementation bug or truncation slips through. Compute it once while
   encrypting blocks; verify while decrypting. *(Implemented in the encrypted
   footer and verified by full decryption/export.)*
4. **Compression toggle and advice.** Add an encryption option
   `compress: true/false`. Enabled means per-block compression with automatic
   fallback to raw when compression is not smaller (already implemented);
   disabled stores every block raw. Return compression statistics (bytes
   saved, ratio) so the UI can say whether compressing this file makes sense.
   Record the choice in the authenticated header for transparency. *(Implemented:
   `EncryptOptions.compress`, `EncryptReport`, UI import toggle/advice and footer
   option bit 0.)*

## Order of work

1. **Block format + tests**, remove legacy v1/v2 container code. *(done)*
2. **Remove WebDAV mount** from the application and dependencies. *(done)*
3. **Simplify setup and password handling** (no mandatory mouse entropy, no
   trimmed fallback). *(done)*
4. **Extend metadata** for directory paths, optional expiry, plaintext SHA-256
   and compression option/statistics. *(done: directory paths/markers,
   expiry, SHA-256 in footer, compression toggle/report/advice, directory tree
   export)*
5. **Split attempt state** from the cryptographic configuration. *(done: `.vault-state.json`)*
6. **CI, release script, documentation**. *(done: CI workflow, `FORMAT.md`,
   frozen candidate test vector in `tests/vectors.rs`; release signing key is
   generated outside the repository when publishing)*
7. **Mount Drive from scratch** (native filesystem engine + block cache). *(done:
   block-backed `VaultFs`, lazy range reads, debounced atomic writes, vault lock,
   native WinFsp 2.x adapter. Validated on a real WinFsp 2.x installation with
   files/dirs, Unicode names, pagination, overwrite/truncate, rename/replace,
   Git commit/branch checkout, remount persistence, normal and forced unmount.
   The real-drive tests found and fixed two bugs: case-insensitive paths now
   keep the stored parent casing, and the drive returns a valid default security
   descriptor owned by the current user so Git and Windows tools accept it.)*

## Next steps after 1.0 preparation

1. **Streaming export and background decoding.** Export large files without
   loading the whole plaintext into RAM; move large PDF/image rendering off the
   UI thread. Text viewing is already paged by 1 MiB range reads and PDF pages
   render on demand.
2. **Release hardening.** Authenticode signing, publishing the Ed25519 release
   key/signature, reproducible builds and dependency audit in CI.
3. **Public threat model and third-party security review.**
4. **Optional sharing and hardware factors.** Hybrid `X25519 + ML-KEM-768`
   recipient encryption and FIDO2/TPM as a real second factor, designed only
   after the single-vault core is stable.
