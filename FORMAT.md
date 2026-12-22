# `.vault` Container Format (version 1, pre-release)

This document describes the block-based `.vault` format implemented in
`src/vault_format/`. It is a pre-release candidate: no stable release exists
yet. The first stable release will freeze this format as version 1.

All integers are big-endian. Encrypted payloads are authenticated with the
file's AEAD cipher suite (currently suite 1 = XChaCha20-Poly1305). The prefix
fields themselves are unencrypted and covered as AAD by the header, blocks and
footer.

## Layout

```text
prefix (70) | encrypted header (N) | block 0 | block 1 | ... | encrypted footer (F) | footer length (4)
```

## Prefix (70 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic: `VAULT\0\x01\0` |
| 8 | 16 | Random per-file HKDF salt |
| 24 | 24 | Header nonce (suite 1: 24-byte XChaCha20-Poly1305 nonce) |
| 48 | 16 | Random 16-byte prefix for block/footer nonces |
| 64 | 2 | Cipher suite ID (`u16`; `1` = XChaCha20-Poly1305) |
| 66 | 4 | Encrypted header length `N` (`u32`, ciphertext + 16-byte tag) |
| 70 | `N` | Encrypted JSON metadata header |

* `N` must be in `16..=1,048,576` (tag minimum to 1 MiB).
* Only suite ID `1` (XChaCha20-Poly1305) is implemented. Unknown or
  unimplemented suite IDs are rejected with `UnsupportedCipherSuite` before any
  key derivation or header decryption.
* Header AAD is the complete 70-byte prefix.

## Keys

Per-file keys are derived from the vault master key with HKDF-SHA256:

* HKDF salt: the 16-byte file salt from the prefix.
* HKDF `info`: ASCII label followed by the 2-byte suite ID:
  * `ciphersneaker/v1/file/header-key` + suite ID — header key;
  * `ciphersneaker/v1/file/block-key` + suite ID — block key;
  * `ciphersneaker/v1/file/footer-key` + suite ID — footer key.
* Keys are 32 bytes and are zeroized on drop.

## Encrypted header

The plaintext is UTF-8 JSON metadata (no trailing bytes):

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
* `original_size`: original plaintext size in bytes, at most 1 TiB.
* `created_at`: Unix seconds (UTC).
* `mime_type`: printable ASCII `type/subtype` essence (optional parameters),
  at most 255 bytes.
* `relative_path` (optional; omitted for root files): virtual vault path with
  `/` separators, at most 4096 UTF-16 code units. Every component follows the
  `original_name` rules; the last component must equal `original_name`.
* `is_directory` (optional; omitted when `false`): directory marker. A
  directory marker has `original_size = 0`, `mime_type = "inode/directory"`,
  zero blocks, and should carry `relative_path`. Non-directory files cannot use
  `"inode/directory"`.
* `expires_at` (optional; omitted when absent): expiry timestamp as Unix
  seconds (UTC). At `now >= expires_at` decryption, export and range reads are
  rejected with `Expired`; metadata listing still works so the app can delete
  the container. There is no background deletion while the app is closed.
* Unknown JSON fields are rejected. Only metadata inside the encrypted header
  reveals names, sizes, types and paths; physical `.vault` files are flat.

The header ciphertext (JSON + 16-byte tag) is `N` bytes.

## Blocks

The plaintext is split into blocks of up to 64 KiB (`65,536` bytes). Every
block except the last is exactly 64 KiB; the last block length is derived from
`original_size`. Files of size zero (including directory markers) have zero
blocks; no zero-length block is ever encoded.

Each block record:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Block index (`u64`) |
| 8 | 1 | Flags (`0` = raw, `1` = Zstandard-compressed) |
| 9 | 3 | Reserved, must be zero |
| 12 | 4 | `stored_len` (`u32`; ciphertext + 16-byte tag) |
| 16 | 4 | `plaintext_len` (`u32`; 1..=65,536) |
| 20 | `stored_len` | AEAD ciphertext + tag |

* Block nonce = 16-byte block nonce prefix + 8-byte block index.
* Block AAD = 70-byte prefix + encrypted header + 20-byte record header.
* `plaintext_len` must be the canonical length derived from `original_size`
  and the index.
* `stored_len` must be in `16..=65,552`.
* If flags = 1, the decrypted payload is one Zstandard block expanded to
  exactly `plaintext_len` bytes; otherwise its length must equal
  `plaintext_len`. The writer compresses a block (Zstandard level 1) only when
  the result is strictly smaller; otherwise it stores the block raw.
* The reader authenticates a block before decrypting or decompressing it.

## Footer

The footer stores an offset table for O(1) random range reads and ends the body
exactly.

Footer plaintext:

```text
u64 block_count              (number of blocks)
u64 body_end                 (byte offset where the footer begins; end of blocks)
u8  plaintext_sha256[32]     (SHA-256 of the whole original plaintext)
u64 options                  (bit 0 = compression enabled; other bits must be 0)
u64 offset[block_count]      (container-relative offset of each block record)
```

* Footer nonce = 16-byte nonce prefix + `u64::MAX` (`0xffffffffffffffff`).
* Footer ciphertext length `F = 56 + 8 * block_count + 16`:
  plaintext length plus the 16-byte AEAD tag. The fixed 56 bytes are
  `block_count`, `body_end`, `plaintext_sha256` and `options`.
* Footer AAD = 70-byte prefix + encrypted header + ASCII `CSFTR001` + `F` as
  `u32` big-endian.
* After the footer ciphertext comes `F` itself as a `u32` big-endian (4 bytes).
* Footer validation:
  * `block_count` equals `ceil(original_size / 65,536)` (0 for empty files);
  * `body_end` equals the computed start of the footer, so appended data or a
    duplicated footer changes `body_end` and is rejected;
  * offsets are strictly increasing, start at the end of the header, stay
    before the footer, and the last block record fits before the footer;
  * `F` must match the expected footer length;
  * `options` must not set unknown bits (bit 0 records whether compression was
    enabled when the file was written; block flags still control per-block
    decompression).
* Full sequential decryption recomputes the plaintext SHA-256 while
  authenticating blocks and rejects any mismatch with `PlaintextHashMismatch`.
  AEAD already authenticates every block; the stored SHA-256 is an explicit
  end-to-end export/decryption check. Range reads authenticate only the footer
  and overlapping blocks, so they do not recompute the whole-file hash.

## Reading and writing

* **Header-only metadata:** read the 70-byte prefix and encrypted header only;
  never touch blocks or footer.
* **Full sequential decrypt:** authenticate each block in order, deliver its
  plaintext, then authenticate the footer and require EOF (no trailing bytes).
* **Range read:** locate the footer from EOF, authenticate it, then
  authenticate only the blocks overlapping `[offset, offset + length)`.
  Ranges past EOF are truncated to EOF; `offset > original_size` is
  `InvalidRange`.
* **Atomic file write:** encrypt to a unique temporary file
  (`.ciphersneaker-<random>.tmp`) in the destination directory, `flush`,
  `sync_all`, then rename. Existing destinations are never overwritten.
* **Directory markers:** encrypted with `encrypt_directory_marker`; zero blocks,
  same header/footer layout.
* **Secure deletion:** overwrite the whole file with zeros, flush, `sync_all`,
  unlink (best effort only; see README limitations).

## Constants

| Constant | Value |
|---|---:|
| Magic | `VAULT\0\x01\0` |
| Prefix length | 70 |
| Header max encrypted length | 1 MiB |
| Block plaintext size | 64 KiB |
| Block record header | 20 bytes |
| Max block stored length | 65,552 bytes |
| Footer fixed plaintext | 56 bytes |
| Footer option bit 0 | compression enabled |
| Max blocks | 16,777,216 |
| Max plaintext size | 1 TiB |
| Max header JSON name | 255 UTF-16 units |
| Max relative path | 4096 UTF-16 units |
| Max MIME type | 255 bytes |
| Suite 1 (implemented) | XChaCha20-Poly1305 |

## Frozen test vector (v1 candidate)

The integration test `tests/vectors.rs` builds a container independently from
the production writer using only the public primitives and this document.

Inputs:

- master key: 32 bytes of `0x0b`
- file salt: 16 bytes of `0x10`
- header nonce: 24 bytes of `0x20`
- block nonce prefix: 16 bytes of `0x30`
- suite ID: `1` (XChaCha20-Poly1305)
- metadata: `original_name = "vectored.txt"`,
  `original_size = 70000`, `created_at = 1700000000`,
  `mime_type = "text/plain"`, `relative_path = "Docs/vectored.txt"`,
  `expires_at = 1900000000`, `is_directory = false`
- plaintext: 70,000 bytes, byte `i = ((i * 37 + 11) mod 251)`
- options: compression disabled (`0`), no directory flag

Expected result:

- container length: **70,413 bytes**
- container SHA-256:
  `b069f9d3b06eb543bad4f382b0655b11e4ad52f7dabcc8a64b1b662716c46b9e`

Any change to this digest is a format break and must be accompanied by a new
format version. This candidate becomes format version 1 when the first stable
release is tagged.
