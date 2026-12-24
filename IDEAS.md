# Ideas outside the plan

The active project plan is [ROADMAP.md](ROADMAP.md). This file is only an archive
of ideas deliberately deferred until after 1.0. An idea appearing here is not a
promise to implement it or include it in a release. Research notes live in
[RESEARCH.md](RESEARCH.md).

## Elevated risk

These capabilities belong to a separate optional mode for users facing elevated
threats: pressure, forced unlocking, inspection, or the need for plausible
deniability. They are not part of the ordinary personal vault, are disabled by
default and require a separate threat model and safe UX. The program must not
promise protection under physical coercion or device seizure.

- **Decoy password (duress/decoy).** A separate password opens a plausible decoy
  vault and grants no access to the real one; behaviour and traces must not
  reveal the hidden data set.
- **Panic password.** A separate password triggers emergency destruction of
  data, keys, journals, caches and reachable backups available to the
  application. It requires a separate safe UX and an honest description of
  erasure limits on SSDs, snapshots and external copies. This is not the
  existing **Panic Lock**, which only locks immediately and discards pending
  mount writes; it does not destroy data or provide a decoy.
- **Metadata concealment.** Padding containers to a common size or fixed size
  classes, and normalising external timestamps. This changes the format and is
  not part of the first-priority leak perimeter.
- **Deep GPU-memory protection.** Do not leave decrypted content in GPU
  textures, driver caches or DWM previews. This cannot be guaranteed at the
  application level. The Stage B baseline covers clipboard and screen-capture
  exclusion, but deep GPU cleanup remains outside 1.0.

## Technical evolution after 1.0

- **Suite 2: AES-256-GCM** as a cipher choice for new files. The authenticated
  `suite_id` and separate HKDF labels already exist; unique 12-byte nonces, a
  concrete reason to add it and tests are still required.
- **Background deletion.** Move overwriting of large folders into a background
  job with progress; cancellation only between files.
- **Sharing and hardware factors.** Hybrid `X25519 + ML-KEM-768` / HPKE for
  recipients and FIDO2/TPM as a real second factor. Design this after the
  single-vault core is frozen.
- **Safe display of a chosen file during a stream.** An explicit confirmed
  action that does not expose the rest of the vault; not a default mode.

## Research and certification

These are not 1.0 requirements or release blockers. The current Suite 1 and
Argon2id must not be declared compatible with them without a separate gap
analysis and a decision to change the profile.

- [NIST SP 800-88 Rev. 2 — Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r2/final):
  an honest description of erasure and its limits for a future panic password.
- [NIST SP 800-132 — Recommendation for Password-Based Key Derivation: Part 1: Storage Applications](https://csrc.nist.gov/pubs/sp/800/132/final):
  requirements for deriving keys from passwords; the current Argon2id must not
  be replaced automatically.
- [CNSA 2.0 — Commercial National Security Algorithm Suite 2.0](https://www.nsa.gov/Resources/CNSA-Suite/):
  the NSA cryptographic profile for national security systems (NSS), not a
  generic "Top Secret" label. Current and planned project algorithms must not be
  claimed compatible without a separate analysis.
