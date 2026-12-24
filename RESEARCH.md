# Research notes

Technical notes for selected pre-1.0 work and for deferred post-1.0 research.
The active commitments and their order live only in [ROADMAP.md](ROADMAP.md);
this file neither adds scope nor promises implementation. [IDEAS.md](IDEAS.md)
is the archive of deferred ideas. Stages A and B are complete; Stage C has
implemented the selected pre-1.0 capabilities (format v2, AES-256-GCM, size
classes, fixed timestamps and background deletion); Stages D and E remain open.

## Cipher suites

Per-file suite selection is already partly wired in: the authenticated
`suite_id` is in the prefix/AAD, and per-suite HKDF labels prevent key reuse
across suites. See [FORMAT.md](FORMAT.md).

- **Suite 1 — XChaCha20-Poly1305 (implemented, default).** 192-bit nonce,
  no hardware-AES dependency, used for header, blocks and footer.
- **Suite 2 — AES-256-GCM (selected for 1.0).** Requirements and acceptance
  criteria are in ROADMAP Stage C; this is design context, not a second plan.
  Same 256-bit key and 128-bit tag; AES-NI acceleration on modern CPUs is a
  possible benefit but needs a measurement. It requires 12-byte nonces with no
  reuse across header, blocks and footer or across files. A per-file prefix
  combined with roles and block indices is a candidate construction, never
  random nonces on a counter that can wrap. The current 24-byte header nonce
  and prefix layout need revision. Nonce-misuse-resistant SIV modes are not
  selected by AES-256-GCM and remain research below.
- **Suite 3 — GOST MGM (speculative candidate, no suite ID allocated).** Only
  in a separate build with a certified provider; not part of the portable build.
- **Rejected by design:** unauthenticated modes (CBC, CTR, CFB, ECB, raw XTS),
  deprecated ciphers (3DES, RC4, Blowfish), homemade cascades and unknown suite
  IDs.

## Notes for the completed Stage C work

- **Streaming AEAD designs:** age STREAM, Google Tink Streaming AEAD and the AWS
  Encryption SDK are references for ROADMAP Stage C, not proof that the
  current block container already matches a published design. Compare
  per-chunk nonces, framing, AAD and final-chunk handling, record every
  deviation and decide what to adopt before freezing format version 2.
- **Metadata concealment:** size classes trade externally visible length
  buckets for storage overhead, and timestamp normalisation is constrained by
  Windows filesystem behaviour. Padding and any length metadata must remain
  authenticated; coverage and remaining leaks belong in the Stage C
  requirements and the public limits, not in a separate promise.
- **Deletion limits:** [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final)
  is a reference for describing what best-effort overwrite can and cannot
  erase during Stage C background deletion. It is not a certification
  requirement or a claim of compliance. Crypto-erasure is a different design
  and remains deferred below.

## Future work to evaluate after 1.0

- **Nonce-misuse resistance:** AES-GCM-SIV (RFC 8452) or AES-SIV (RFC 5297).
- **Crypto-erasure:** per-file random data keys wrapped by the master key, so
  deleting wrapped keys can erase files independently of overwrite behavior.
- **Sharing:** HPKE (RFC 9180) and hybrid `X25519 + ML-KEM-768` recipient
  encryption; FIDO2/TPM as a real second factor instead of TOTP.
- **Password-based KDF:** [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final)
  is a post-1.0 research reference. The pre-1.0 baseline keeps Argon2id; moving
  to PBKDF2 or claiming compliance requires an explicit profile and gap
  analysis.
- **CNSA 2.0:** [Commercial National Security Algorithm Suite 2.0](https://www.nsa.gov/Resources/CNSA-Suite/)
  is a post-1.0 research reference for a future NSS/compliance profile, not a
  baseline requirement. Suite 1 (XChaCha20-Poly1305) and the planned
  X25519 + ML-KEM-768 hybrid are not a CNSA 2.0 suite without a separate gap
  analysis.
- **Tracked standards:** RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 8439
  (ChaCha20-Poly1305), XChaCha20-Poly1305 draft, FIPS 203/204/205 for
  post-quantum primitives when a sharing mode exists.
