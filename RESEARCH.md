# Research Backlog (pre-1.0)

This file tracks standards, specifications and books that can improve
CryptoSneaker. Nothing here is a promise to implement; each item needs a
concrete use case, tests and a threat-model benefit.

## Per-file cipher suite selection

Goal: each `.vault` file can be encrypted with a chosen authenticated cipher
suite, stored in the authenticated header/prefix. Decryption dispatches on the
stored suite ID. This is crypto agility for compliance, interoperability and
user preference, not a claim that one 256-bit AEAD is stronger than another.

Design (implemented for suite 1; suites 2 and 3 are future work; see
[FORMAT.md](FORMAT.md) and `tests/vectors.rs` for the current specification and
frozen test vector):

- Add `suite_id: u16` to the fixed prefix (inside header/block/footer AAD). *(done)*
- Suite `1`: XChaCha20-Poly1305 (current default).
- Suite `2`: AES-256-GCM (only after a concrete FIPS/enterprise requirement).
- Suite `3`: reserved for GOST MGM in a separate certified build.
- Include `suite_id` in HKDF labels so keys never cross suites.
- `EncryptOptions { suite, compress }`; unknown suites return a clear error.
- Never support unauthenticated modes (CBC, CTR, CFB, ECB, raw XTS without a
  separate integrity mechanism), deprecated ciphers (3DES, RC4, Blowfish) or
  homemade cascades.
- AES-GCM uses 12-byte nonces; derive a unique nonce per block from the random
  prefix and block index with no wrap risk.

Paranoia is better served by strong keys, key files, real hardware factors,
offline backups, signed reproducible builds and a clear threat model than by a
long algorithm dropdown.

## Standards and drafts to track

- **RFC 9106** Argon2 (implemented), **RFC 5869** HKDF (implemented),
  **RFC 8439** ChaCha20-Poly1305, **XChaCha20-Poly1305** IRTF draft
  (implemented via RustCrypto).
- **RFC 5116** AEAD interface, **RFC 7253** OCB, **RFC 8452** AES-GCM-SIV,
  **RFC 5297** AES-SIV — nonce-misuse-resistant alternatives to study.
- **RFC 9180** HPKE — hybrid public-key encryption for sharing files with
  recipients without sharing the vault password.
- **RFC 9580** OpenPGP (2024 crypto refresh) — v6 keys, AEAD packets, Argon2
  S2K; useful reference for recipient and password-wrap design.
- **age** file format (`age-encryption.org/v1`) and rage implementation —
  simple recipient-based file encryption, STREAM payload, scrypt, ASCII armor.
- **Google Tink Streaming AEAD** and **AWS Encryption SDK** message formats —
  segment/frame design, per-chunk nonces, key commitment, streaming tests.
- **NIST FIPS 203/204/205** (ML-KEM, ML-DSA, SLH-DSA) and CFRG hybrid KEM
  drafts — relevant only when a public-key sharing mode exists.
- **[NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final)** media sanitization — honest limits of secure
  deletion; crypto-erasure via per-file keys is worth evaluating.
- **RFC 9420** MLS — future group/multi-recipient vault sharing, not MVP.
- **RFC 9058 / GOST R 34.12/34.13** — GOST MGM mode only in a separate
  certified build with a certified crypto provider.
- Hybrid post-quantum KEM drafts (X25519 + ML-KEM-768, HPKE ML-KEM variants) —
  watch until stable libraries and test vectors exist.

Draft standards are read for design ideas; code changes need stable
specifications, published test vectors and reviewed implementations.

## Books and operational ideas

Technical foundations first:

- *Security Engineering* — Ross Anderson: threat modelling, attack trees,
  economics of security.
- *Cryptography Engineering* — Ferguson, Schneier, Kohno: key management,
  protocol design, implementation pitfalls.
- *Real-World Cryptography* — David Wong; *Serious Cryptography* —
  Jean-Philippe Aumasson: practical AEAD, KDF, key exchange and PQ overview.
- *Engineering Trustworthy Systems* — O. Sami Saydjari and similar systems
  security texts: assurance cases, defence in depth.

Memoirs and investigations (for threat models and operational security, not
cryptographic primitives):

- Edward Snowden, *Permanent Record*: assume endpoint compromise, minimize
  stored plaintext, reduce metadata, verify releases.
- *Countdown to Zero Day* (Kim Zetter), *Sandworm* (Andy Greenberg), *This Is
  How They Tell Me the World Ends* (Nicole Perlroth): supply chains, zero-day
  markets, destructive malware, offline backups.
- Kevin Mitnick, *Ghost in the Wires* / *The Art of Invisibility*: social
  engineering, recovery-process abuse, physical threats.
- *Data and Goliath* / *Click Here to Kill Everybody* (Bruce Schneier):
  surveillance and threat-model framing.

Ideas to evaluate from these sources:

- **Assume the endpoint is compromised sooner or later.** Minimise plaintext
  lifetime, wipe buffers, avoid plaintext caches, offer read-only sessions.
- **Abuse of recovery is a real attack path.** Recovery codes must be offline,
  masked and rotate on use/reset; do not let recovery silently bypass all
  policy.
- **Supply-chain and update security.** Signed Ed25519 releases, reproducible
  builds, checksums, CI on a clean runner, no unverified auto-updates.
- **Metadata minimisation.** Flat physical storage, encrypted original names,
  avoid plaintext folder names on disk.
- **Crypto-erasure and per-file keys.** A random data key per file, wrapped by
  the master key, makes key destruction and future TTL/revocation simpler.
- **Backups and restore drills.** Recovery that is never tested is not a
  recovery; test full restore flows in CI.
- **Do not over-promise anti-forensics.** Overwriting on SSDs, shadow copies and
  snapshots is best effort; document limitations instead of selling secrecy.
- **Plausible deniability is risky.** Hidden volumes/steganography can cause
  data loss and give false confidence; keep as a separate advanced option only
  if a clear user need appears.
- **Simple, inspectable formats beat feature swarms.** Publish test vectors and
  a format specification when the format freezes at 1.0.
