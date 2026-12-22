#!/usr/bin/env python3
"""Append a CipherSneaker integrity trailer to a built executable.

Usage:
    python scripts/seal_exe.py target/release/CipherSneaker.exe

Trailer format: b"CSH25601" + SHA-256(prefix). Windows ignores this PE overlay,
so the sealed executable stays runnable. Run this after every release build.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

MAGIC = b"CSH25601"
TRAILER_LEN = len(MAGIC) + 32


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2

    path = Path(sys.argv[1])
    if not path.is_file():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 1

    data = path.read_bytes()
    if len(data) < TRAILER_LEN:
        print("error: file is too small to be a PE executable", file=sys.stderr)
        return 1

    # Refuse to seal twice; strip a stale trailer so resealing works.
    if len(data) >= TRAILER_LEN and data[-TRAILER_LEN : -TRAILER_LEN + len(MAGIC)] == MAGIC:
        prefix = data[:-TRAILER_LEN]
        if hashlib.sha256(prefix).digest() == data[-32:]:
            print(f"already sealed: {path}")
            return 0
        data = prefix
        print("stripped a stale integrity trailer")

    digest = hashlib.sha256(data).digest()
    path.write_bytes(data + MAGIC + digest)
    print(f"sealed {path}")
    print(f"protected bytes: {len(data)}")
    print(f"sha256: {digest.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
