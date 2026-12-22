# CipherSneaker Roadmap (pre-1.0)

There are no stable releases yet. Until 1.0 the container format, configuration
schema and internal APIs may change. The first stable release will declare the
block container format as **version 1** and freeze it (see
[FORMAT.md](FORMAT.md) and the frozen vector in `tests/vectors.rs`).

## Current state

Implemented through stage 0.8:

- Argon2id envelope keys, optional key file, recovery code, optional TOTP,
  persistent failed-attempt throttling and MIT-licensed portable release.
- Block-based `.vault` format with authenticated header/footer, per-suite HKDF
  keys, encrypted metadata, plaintext SHA-256, per-block Zstandard compression,
  random range reads and atomic file writes.
- Desktop explorer, Secure Viewer, internal text editor, Secure Notes,
  favorites, private clipboard, read-only/Work sessions, accessibility and
  executable self-hash check.
- Document history and Crash Recovery journals, backup generations with Test
  Recovery, encrypted move transactions, Vault Doctor, statistics and duplicate
  finder.
- Native WinFsp 2.x Mount Drive with debounced atomic writes, vault lock and
  real-drive roundtrip tests.
- Modular layout: `vault_format/` (header, block, footer, reader, writer,
  verification), `auth/` (config, password, totp, throttle), `storage/`
  (transactions, backup, health, verified) and `app/` (session, import, export,
  editor, recovery and UI panels).

## Remaining before 1.0

### 0.9 — Release hardening

- Publish a public threat model and security notes.
- Add dependency audit to CI (for example `cargo-audit` or `cargo-deny`).
- Document and automate reproducible builds.
- Authenticode-sign the Windows executable.
- Generate/publish the Ed25519 release key, detached signatures and SHA-256
  checksums outside the repository.

### 1.0 — Freeze

- Independent third-party security review.
- Verify the frozen format against public test vectors.
- Freeze `FORMAT.md` as format version 1 and tag the first stable release.

## Post-1.0 ideas

- **Per-file cipher suites.** Suite 2 = AES-256-GCM with unique 96-bit nonces
  derived per file/block, exposed as a per-file choice for new files; GOST MGM
  only in a separate certified build. The authenticated `suite_id` and
  per-suite HKDF labels already exist. Unknown suites, unauthenticated modes and
  homemade cascades stay rejected.
- **Optional sharing and hardware factors.** Hybrid `X25519 + ML-KEM-768` /
  HPKE recipient encryption and FIDO2/TPM as a real second factor, designed
  after the single-vault core is frozen.
- **Background deletion.** Move zero-overwrite deletion of large folders into a
  cancellable-between-files background job with progress.

## Security invariants to keep

- Argon2id stretching with fresh salts and validated parameters.
- Independent password and recovery wraps of the random vault master key.
- AEAD for header, blocks and footer, with AAD binding prefix and encrypted
  header; cipher suite ID authenticated in prefix, AAD and HKDF labels.
- Exact original-size checks, canonical block lengths and decompression limits.
- Zeroization of keys and plaintext buffers; no secrets in `Debug` output or
  logs.
- Atomic writes through temporary file, `sync_all` and rename.
- Stop I/O and wipe caches before the master key is dropped.
- Safe original-name, MIME, path and size validation.

See [IDEAS.md](IDEAS.md) for the short Russian backlog and
[RESEARCH.md](RESEARCH.md) for concrete crypto/format candidates.
