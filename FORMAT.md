# `.vault` Container Format (version 2, pre-release candidate)

This document specifies the only container format currently supported by
`src/vault_format/`. It is a pre-release candidate: no stable release exists
yet, and the first stable release will freeze version 2 with independent
vectors. Containers from earlier pre-release builds (version 1) are not
supported. Version 2 currently supports three authenticated cipher suites.

All integers are big-endian. Every encrypted payload is authenticated with the
file's AEAD suite. The cleartext prefix is covered as associated data (AAD) by
the header, every block and the footer.

## Cipher suites and nonce slots

| Suite ID | AEAD | Key length | Nonce length | Tag length |
|---:|---|---:|---:|---:|
| `1` | XChaCha20-Poly1305 | 32 bytes | 24 bytes | 16 bytes |
| `2` | AES-256-GCM | 32 bytes | 12 bytes | 16 bytes |
| `3` | Kuznyechik-MGM | 32 bytes | 16 bytes | 16 bytes |

Suite 1 is the default for new files. Suite 2 is selectable for new files in
the application preferences and is never selected automatically. Suite 3 is
also selectable for new files and is never selected automatically. All three
suites are accepted for writes and reads. Unknown suite IDs are rejected with
`UnsupportedCipherSuite` before key derivation or decryption.

The fixed prefix reserves nonce slots large enough for all suites. Unused
bytes in a slot must be zero:

* Header nonce slot: 24 bytes. Suite 1 uses all 24 random nonce bytes; suite 2
  uses the first 12 random bytes and the remaining 12 bytes must be zero; suite
  3 uses the first 16 random bytes and the remaining 8 bytes must be zero.
* Body nonce-prefix slot: 16 bytes. Suite 1 uses all 16 random prefix bytes;
  suite 2 uses the first 4 random bytes and the remaining 12 bytes must be
  zero; suite 3 uses the first 8 random bytes and the remaining 8 bytes must be
  zero. The 8-byte big-endian block index completes each body or footer nonce.
  For suite 3, the most significant bit of the first header-nonce and
  body-prefix bytes must be clear, as required by MGM.

A non-zero unused byte makes the prefix invalid. Per-file keys are unique
because a fresh random 16-byte salt is used for every file; within one file
the block counter is used once for each index and once with `u64::MAX` for the
footer under a separate footer key. Header encryption uses a separate header
key and an independently random nonce. Nonces are therefore not reused under
one key in any suite. The random 4-byte prefix for suite 2 is defence in depth,
not the source of uniqueness: the per-file key and counter carry it. Suite 3's
MGM nonce restriction is validated in the prefix parser before decryption.

## Layout

```text
prefix (70) | encrypted header (N) | block 0 | block 1 | ... | encrypted footer (F) | footer length (4)
```

The total file length is a documented size class, not the exact unpadded
length. The footer plaintext contains the authenticated padding.

## Prefix (70 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic: `VAULT\0\x02\0` |
| 8 | 16 | Random per-file HKDF salt |
| 24 | 24 | Header nonce slot (suite-specific, see above) |
| 48 | 16 | Random body nonce-prefix slot (suite-specific, see above) |
| 64 | 2 | Cipher suite ID (`u16`; `1` = XChaCha20-Poly1305, `2` = AES-256-GCM, `3` = Kuznyechik-MGM) |
| 66 | 4 | Encrypted header length `N` (`u32`, ciphertext + 16-byte tag) |
| 70 | `N` | Encrypted JSON metadata header |

* `N` must be in `16..=1,048,576` (tag minimum to 1 MiB).
* Header AAD is the complete 70-byte prefix.

## Keys

One 256-bit master key belongs to the vault. Per-file subkeys are derived with
HKDF-SHA256:

* HKDF salt: the 16-byte file salt from the prefix.
* HKDF `info`: an ASCII label followed by the 2-byte suite ID:
  * `ciphersneaker/v1/file/header-key` + suite ID — header key;
  * `ciphersneaker/v1/file/block-key` + suite ID — body-block key;
  * `ciphersneaker/v1/file/footer-key` + suite ID — footer key.
* Keys are 32 bytes, distinct per role and suite, and zeroized on drop.

The labels spell `v1` for historical domain separation and are not an on-disk
container version. The magic distinguishes the framing; the suite ID in every
label separates suites.

## Encrypted header

The plaintext is UTF-8 JSON metadata. The writer emits compact JSON with no
trailing bytes; the reader also accepts insignificant JSON whitespace:

```json
{
  "original_name": "report.pdf",
  "original_size": 12345,
  "created_at": 1700000123,
  "mime_type": "application/pdf",
  "relative_path": "Docs/2026/report.pdf",
  "expires_at": 1900000000
}
```

* `original_name`: single Windows-safe path component, 1..=255 UTF-16 code
  units, no control or forbidden characters (`< > : " / \ | ? *`), no trailing
  space or dot, not a reserved device name (`CON`, `NUL`, `COM1`, ...).
* `original_size`: original plaintext size in bytes, at most 1 TiB. This is
  the authoritative content length; footer padding never changes it.
* `created_at`: Unix seconds (UTC).
* `mime_type`: non-empty printable ASCII (bytes `0x20..=0x7e`), at most 255
  bytes, no leading or trailing whitespace, and an initial `type/subtype` pair
  (two non-empty fields separated by `/`). Text after the first `;` is not
  parsed or RFC-validated.
* `relative_path` (optional; omitted for root files): virtual vault path with
  `/` separators, at most 4096 UTF-16 code units. Every component follows the
  `original_name` rules; the last component must equal `original_name`.
* `is_directory` (optional; omitted when `false`): directory marker. A
  directory marker has `original_size = 0`, `mime_type = "inode/directory"`,
  zero blocks. `VaultMetadata::directory` always sets `relative_path`, but the
  decoder does not require it for a marker. Non-directory files cannot use
  `"inode/directory"`.
* `expires_at` (optional; omitted when absent): expiry timestamp as Unix
  seconds (UTC). At `now >= expires_at` decryption, export and range reads are
  rejected with `Expired`; metadata listing still works so the app can delete
  the container. There is no background expiry timer while the app is closed.
* Unknown JSON fields are rejected. Names, paths, sizes, types, times and the
  original plaintext length are inside the encrypted header; physical `.vault`
  files have random names and a flat directory layout.

The header ciphertext (JSON + 16-byte tag) is `N` bytes. It is encrypted with
the suite's AEAD and the derived header key; the complete prefix is AAD.

## Blocks

The plaintext is split into blocks of up to 64 KiB (`65,536` bytes). Every
block except the last is exactly 64 KiB; the last block length is derived from
`original_size`. Files of size zero, including directory markers, have zero
blocks; no zero-length block is ever encoded.

Each block record:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Block index (`u64`) |
| 8 | 1 | Flags: bit 0 = Zstandard-compressed, bit 1 = final block |
| 9 | 3 | Reserved, must be zero |
| 12 | 4 | `stored_len` (`u32`; ciphertext + 16-byte tag) |
| 16 | 4 | `plaintext_len` (`u32`; 1..=65,536) |
| 20 | `stored_len` | AEAD ciphertext + tag |

* Block nonce = random body prefix for the suite (16 bytes for suite 1, 4
  bytes for suite 2, 8 bytes for suite 3) followed by the 8-byte big-endian
  block index; unused high bytes of the 24-byte in-memory nonce buffer are
  zero.
* Block AAD = 70-byte prefix + encrypted header + 20-byte record header.
  The record header therefore binds the index, flags including finality,
  lengths and the selected suite through the prefix.
* `plaintext_len` must be the canonical length derived from `original_size`
  and the index. `stored_len` must be in `16..=65,552`.
* In version 2, every non-empty file has the final-block bit set on the last
  block and clear on every earlier block. The reader rejects a missing final
  bit, an unexpected final bit, and reserved flag bits. A zero-block file is
  ended by its authenticated footer; there is no synthetic empty block.
* If compression is set, the decrypted payload must expand to exactly
  `plaintext_len` bytes; otherwise its length must equal `plaintext_len`. The
  writer emits Zstandard at level 1 only when it is strictly smaller and never
  sets both compression and final incorrectly. Flags may combine both bits on
  a compressed final block. The reader accepts compressed payloads that the
  Zstandard decoder expands to exactly `plaintext_len` bytes (concatenated
  frames are not rejected).
* The reader authenticates a block before decrypting or decompressing it.

## Footer and authenticated padding

The footer stores an offset table, an end-to-end plaintext hash, the canonical
padding length and padded bytes.

Version 2 footer plaintext:

```text
u64 block_count              (number of content blocks)
u64 body_end                 (byte offset where the footer begins; end of blocks)
u8  plaintext_sha256[32]     (SHA-256 of the whole original plaintext)
u64 options                  (bit 0 = compression enabled; other bits must be 0)
u64 offset[block_count]      (container-relative offset of each block record)
u32 padding_len
u8  padding[padding_len]     (random bytes, authenticated but not interpreted)
```

* Footer nonce = the suite's body nonce prefix followed by `u64::MAX`
  (`0xffffffffffffffff`), under the separate footer key.
* Footer ciphertext length `F = 56 + 8 * block_count + 4 + padding_len + 16`.
* Footer AAD = 70-byte prefix + encrypted header + ASCII `CSFTR002` + `F` as
  `u32` big-endian.
* After the footer ciphertext comes `F` as a `u32` big-endian trailer (4
  bytes). Total container length is `70 + N + body bytes + F + 4`.

### Canonical size classes

Let `footer_start = body_end`, `n = block_count` and
`U = footer_start + 60 + 8*n + 16 + 4` be the unpadded total container length:
70-byte prefix and encrypted header and body are included in `footer_start`;
60 is the fixed footer plaintext part including `padding_len`; `8*n` is the
offset table; 16 is the footer AEAD tag; 4 is the trailer.

The external size class `class(U)` is:

1. `4096` when `U < 4096`;
2. the next power of two at least `U` when `4096 <= U <= 1,048,576` (`U`
   itself when already a power of two);
3. `U` rounded up to the next multiple of `262,144` when `U > 1,048,576`.

The writer chooses `padding_len = class(U) - U`. The padding is random bytes
from the operating-system CSPRNG. The reader recomputes this canonical length
and rejects a wrong `padding_len`, too-short plaintext, extra plaintext, or a
length above `512 KiB`. Any authenticated padding content is accepted; a
modified or truncated footer fails AEAD or canonical-length validation.
The maximum actual padding is below `512 KiB`. Small containers become powers
of two from 4 KiB up to 1 MiB; larger containers hide exact size within a
256 KiB bucket, so their bucket still reveals substantial length information.

Padding affects only the footer ciphertext. `original_size` remains the
authoritative content length and decryption/export return exactly that many
plaintext bytes, never padding.

### Footer validation

* `block_count` must equal `ceil(original_size / 65,536)` (zero for empty
  files), cannot exceed `2^24`, and must fit the plaintext length.
* `body_end` equals the computed footer start. Sequential decryption requires
  EOF after the trailer and rejects appended data or a duplicated footer as
  `TrailingData`; seek reads derive the footer start from EOF and reject a
  shifted boundary.
* Offsets are strictly increasing, start at the end of the header, stay before
  the footer, and leave room for a minimum record after the last offset. The
  format requires offsets to name actual block starts; non-empty range reads
  additionally verify that a selected record fits before the footer.
  Sequential decryption locates blocks by walking records and does not
  cross-check the offset table, but every record and the final footer/trailer
  are still authenticated and the plaintext hash must match.
* `options` must not set unknown bits. Bit 0 is informational writer metadata
  recording whether compression was enabled; it is not a decryption gate and
  block flags control per-block decompression.
* Full sequential decryption recomputes the plaintext SHA-256 while
  authenticating blocks and rejects a mismatch with `PlaintextHashMismatch`.
  AEAD already authenticates every block; the stored SHA-256 is an explicit
  end-to-end export/decryption check. Non-empty range reads authenticate the
  footer and overlapping blocks, so they do not recompute the whole-file hash.

## Reading and writing

* **Header-only metadata:** read the 70-byte prefix and encrypted header only;
  never touch blocks or footer. The metadata parser validates the canonical
  unused nonce bytes before decrypting.
* **Full sequential decrypt:** authenticate each block in order, deliver its
  plaintext, then authenticate the footer and require EOF (no trailing bytes).
  `decrypt_to_writer` delivers each block after that block's AEAD succeeds but
  before footer/hash/trailing-data verification; earlier blocks can therefore
  already be written when a later check fails. Callers must stage output and
  publish it only after `Ok`. `decrypt_bytes` and `decrypt_file` buffer in
  memory and return nothing on error. Version 2 requires the final-block flag
  to match the last block derived from the authenticated original size.
* **Range read:** after authenticating the header and checking expiry,
  `offset > original_size` returns `InvalidRange`. Otherwise the wanted length
  is `min(length, original_size - offset)`. If it is non-empty, locate and
  authenticate the footer from EOF (including its padding), then authenticate
  only blocks overlapping `[offset, offset + length)`. Ranges past EOF are
  truncated to EOF. If the wanted length is zero (including `length == 0` or
  `offset == original_size`), return no bytes after only the header check: do
  not read or authenticate the footer and do not check whether the body is
  truncated, has trailing data, or has a wrong final-block flag outside the
  requested range.
* **File writes:** `encrypt_file_with_options`, `encrypt_open_file` and
  `encrypt_directory_marker_with_options` write to a unique temporary file
  (`.ciphersneaker-` plus 24 lowercase hex digits and `.tmp`) in the
  destination directory, then `flush`, `sync_all`, normalise external
  timestamps, and rename. They reject a destination that already exists at
  their checks, but the final rename can replace a path created concurrently.
  `encrypt_bytes` and `encrypt_reader` do not write files; the latter emits
  padded version 2 bytes and leaves atomic publication to the caller.
  `write_atomic_file` deliberately replaces its destination after syncing and
  normalising a temporary sibling, then renaming it.
* **Directory markers:** encrypted with the selected suite; zero blocks, same
  header/footer layout and size-class padding.
* **Secure deletion:** overwrite the whole live file with zeros in 64 KiB
  writes, flush and `sync_all`, then unlink it. The optional progress callback
  reports bytes written and never controls cancellation. History sidecars are
  unlinked without overwrite, as stated in README. Deletion is best effort:
  SSD wear levelling, filesystem journals, snapshots, backups and cloud copies
  are outside this operation's guarantee.

## Filesystem metadata concealment

Encrypted artifacts are published with creation, last-access and last-write
times set to one fixed value, `2000-01-01 00:00:00 UTC`
(`946684800` Unix seconds), before the final rename. This applies to the vault
format's own atomic file writer and file encryptors, to document publication,
and to Work Session atomic container writes. Timestamp normalisation is best
effort at the operating-system boundary: NTFS is the tested filesystem, other
filesystems may round or ignore values, and a rejected update fails the write
before publication rather than silently publishing a differently stamped
file. No real activity time is stored in the encrypted `created_at` either
where a caller deliberately supplies a constant; callers normally keep their
logical creation time encrypted inside the header.

Not covered by padding or timestamp normalisation:

* plaintext public settings and preferences (`.vault-config.json`,
  `.vault-state.json`, `.ciphersneaker-preferences.json`), keyfiles, recovery
  text and deliberate plaintext exports;
* directory timestamps, the existence and names/count of temporary or final
  files, parent-directory changes when files appear or disappear, total disk
  usage and filesystem allocation/slack, journals or Volume Shadow Copies,
  backups, cloud sync and external copies;
* transient timestamps before the final timestamp update, or a process/system
  crash during publication.

Consequently size classes hide exact container length only within the class;
they do not hide that a vault exists, when files were added or removed, how
many there are, or their coarse sizes. Padding is not plausible deniability.

## Streaming AEAD design basis

The pre-release format was reviewed against the published streaming designs
of [age STREAM](https://raw.githubusercontent.com/C2SP/C2SP/main/age.md),
[Google Tink Streaming AEAD](https://developers.google.com/tink/streaming-aead)
and the [AWS Encryption SDK framed message format](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html).
The format is wire-incompatible with all three and does not claim an
independent security proof or equivalence from this review.

Properties adopted from that family:

* fixed-size authenticated chunks (64 KiB plaintext), with a shorter last
  chunk but no empty chunk;
* a strictly ordered chunk counter and an explicit final-chunk distinction,
  both cryptographically bound into the authentication of the chunk;
* incremental verification and rejection of an end-of-file without an
  authenticated end marker, so truncation and reordering are not silently
  accepted;
* versioned framing and independent reference vectors for the complete bytes.

Deliberate differences in Ciphersneaker's format:

* age composes a 12-byte nonce from an 11-byte chunk counter and one final
  flag byte. Ciphersneaker uses suite-specific nonce lengths, puts the counter
  in the nonce slot, and binds the final bit and canonical record lengths in
  the AAD-covered record header. Tink likewise separates segment counter and
  last-segment distinction; Ciphersneaker records that distinction in the
  authenticated flags rather than as a separate nonce byte.
* AWS framed messages sequence normal and final frames with a distinguished
  final sequence number and authenticate each framed header. Ciphersneaker
  instead authenticates each block's record header, then authenticates an
  encrypted footer containing the count, exact offsets, original plaintext
  hash, options and padding. A non-empty range read authenticates the footer
  before reading an overlapping block.
* Separate HKDF-SHA256 header, body and footer keys per file are derived from
  the vault master key and random per-file salt. The header and footer use
  their own keys and random/counter-separated nonces. The footer and range
  table are specific to this vault format, not imported from the reference
  schemes.
* AES-256-GCM is used only with 12-byte nonces from the counter layout above;
  the 4-byte random prefix supplements but does not replace per-file key
  separation and unique counters. GCM has no nonce-misuse resistance; if a
  future change needs that property it is a new suite and format decision.

A passing structural review and vectors are regression evidence, not a
replacement for the independent external security review still required
before 1.0.

## Constants

| Constant | Value |
|---|---:|
| Magic (version 2) | `VAULT\0\x02\0` |
| Prefix length | 70 |
| Header max encrypted length | 1 MiB |
| Block plaintext size | 64 KiB |
| Block record header | 20 bytes |
| Max block stored length | 65,552 bytes |
| Footer plaintext excluding offsets and padding bytes | 60 bytes (56-byte fixed fields plus 4-byte `padding_len` after the offsets) |
| Footer length field | 4 bytes (`u32`) |
| Max blocks | 16,777,216 |
| Max plaintext size | 1 TiB |
| Minimum size class | 4 KiB |
| Power-of-two class limit | 1 MiB |
| Linear class step above limit | 256 KiB |
| Maximum footer padding bound | 512 KiB |
| Normalised filesystem timestamp | `2000-01-01 00:00:00 UTC` (`946684800`) |
| Max header JSON name | 255 UTF-16 units |
| Max relative path | 4096 UTF-16 units |
| Max MIME type | 255 bytes |
| Suite 1 | XChaCha20-Poly1305 (implemented, default) |
| Suite 2 | AES-256-GCM (implemented, selectable for new files) |
| Suite 3 | Kuznyechik-MGM (implemented, selectable for new files) |

## Test vectors

### Version 2 (current candidate)

`tests/vectors_v2.rs` is an independent byte-level reference assembly: it
derives keys directly with HKDF-SHA256 and literal labels, constructs frame
headers, JSON metadata, footer and padding itself, and uses only the public
AEAD primitives. Padding bytes are a fixed byte pattern for reproducibility;
the production writer uses random padding and therefore produces different
valid bytes with the same canonical length. The production reader must decrypt
these vectors. These complete-container
vectors currently cover suites 1 and 2. Suite 3 has independent RFC 9058
primitive vectors in `tests/crypto.rs`; the format and integration suites cover
its container roundtrips, nonce layout, tampering and suite-selection paths.

Common inputs:

* master key: 32 bytes of `0x0b`
* file salt: 16 bytes of `0x10`
* header nonce: repeated `0x20` in the suite's nonce length; unused slot bytes zero
* body nonce prefix: repeated `0x30` in the suite's prefix length; unused slot bytes zero
* metadata: `original_name = "vectored.txt"`, `original_size = 70000`,
  `created_at = 1700000000`, `mime_type = "text/plain"`,
  `relative_path = "Docs/vectored.txt"`, `expires_at = 1900000000`,
  `is_directory = false`
* plaintext: 70,000 bytes, byte `i = ((i * 37 + 11) mod 251)`
* options: compression disabled (`0`), no directory flag
* two blocks: 65,536 bytes then 4,464 bytes; only block 1 has the final flag
* padding: `padding_len` bytes of `((i * 29 + 7) mod 251)` to reach the
  canonical class. The first block starts after the header; footer offsets are
  the actual offsets; `body_end` is the end of block 1.

| Suite | Container length | SHA-256 |
|---|---:|---|
| 1 XChaCha20-Poly1305 | 131,072 | `a6e4de6e0e3bf1f907edf3b0a23392aff777efcd6ed4acbc8a4515e832259721` |
| 2 AES-256-GCM | 131,072 | `23575339557b63d5bb33dd55f1d71cec65148f14dc7a4c00eef561578101acbe` |

These candidate digests become frozen version 2 release vectors only when the first
stable release is tagged. Once frozen, any digest change is a format break and
requires a new format version; before the freeze, an intentional change must
update this specification and both independent vectors together, with a
stated reason. A stronger release freeze still needs literal metadata JSON
bytes and other independent implementations.
