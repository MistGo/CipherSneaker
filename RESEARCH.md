# Research Backlog (post-1.0)

Concrete cryptography, format and standards candidates for after the pre-1.0
scope (Stages A and B are complete; Stages C and D remain). The active plan is
[ROADMAP.md](ROADMAP.md); [IDEAS.md](IDEAS.md) is the archive of deferred
ideas. Nothing here is a pre-1.0 release blocker or a promise to implement;
each item needs a real use case, tests and a threat-model benefit.

## Cipher suites

Per-file suite selection is already partly wired in: the authenticated
`suite_id` is in the prefix/AAD, and per-suite HKDF labels prevent key reuse
across suites. See [FORMAT.md](FORMAT.md).

- **Suite 1 — XChaCha20-Poly1305 (implemented, default).** 192-bit nonce,
  no hardware-AES dependency, used for header, blocks and footer.
- **Suite 2 — AES-256-GCM (candidate).** Implement when there is a concrete
  hardware/compliance requirement. Same 256-bit key and 128-bit tag; AES-NI
  acceleration on modern CPUs. Needs suite-specific 12-byte nonces: a unique
  per-file prefix combined with the block index/footer marker, never random
  nonces with counter wrap risk.
- **Suite 3 — GOST MGM (speculative candidate, no suite ID allocated).** Only
  in a separate build with a certified provider; not part of the portable build.
- **Rejected by design:** unauthenticated modes (CBC, CTR, CFB, ECB, raw XTS),
  deprecated ciphers (3DES, RC4, Blowfish), homemade cascades and unknown suite
  IDs.

## Future work to evaluate

- **Nonce-misuse resistance:** AES-GCM-SIV (RFC 8452) or AES-SIV (RFC 5297).
- **Crypto-erasure:** per-file random data keys wrapped by the master key, so
  deleting wrapped keys can erase files independently of overwrite behavior.
- **Sharing:** HPKE (RFC 9180) and hybrid `X25519 + ML-KEM-768` recipient
  encryption; FIDO2/TPM as a real second factor instead of TOTP.
- **Streaming design references:** age STREAM, Google Tink Streaming AEAD and
  AWS Encryption SDK message formats (per-chunk nonces, framing, test vectors).
- **Deletion limits:** [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final)
  is a post-1.0 research reference for honest secure-deletion documentation and
  future panic-password limits, not a baseline requirement.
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
