#!/usr/bin/env python3
"""Ed25519 release signing for CryptoSneaker using OpenSSH ssh-keygen.

Usage:
    python scripts/release_sign.py keygen <private-key-path>
    python scripts/release_sign.py sign <exe-path> <private-key-path>
    python scripts/release_sign.py verify <exe-path> <public-key-path> [signature-path]

The private key stays outside the repository and is never committed. The
signature is detached and covers the whole executable, including the appended
integrity trailer. Verification requires the public key (.pub) generated with
the private key.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

NAMESPACE = "cryptosneaker"
SIGNER_IDENTITY = "release@cryptosneaker"


def ssh_keygen() -> str:
    executable = shutil.which("ssh-keygen")
    if executable is None:
        raise SystemExit("error: ssh-keygen was not found in PATH")
    return executable


def command_keygen(key_path: Path) -> int:
    if key_path.exists():
        print(f"error: refusing to overwrite existing key: {key_path}", file=sys.stderr)
        return 1
    key_path.parent.mkdir(parents=True, exist_ok=True)
    return subprocess.call(
        [
            ssh_keygen(),
            "-t",
            "ed25519",
            "-f",
            str(key_path),
            "-C",
            "CryptoSneaker release signing",
        ]
    )


def command_sign(exe_path: Path, key_path: Path) -> int:
    if not exe_path.is_file():
        print(f"error: executable not found: {exe_path}", file=sys.stderr)
        return 1
    if not key_path.is_file():
        print(f"error: private key not found: {key_path}", file=sys.stderr)
        return 1
    signature = Path(str(exe_path) + ".sig")
    if signature.exists():
        signature.unlink()
    result = subprocess.call(
        [
            ssh_keygen(),
            "-Y",
            "sign",
            "-f",
            str(key_path),
            "-n",
            NAMESPACE,
            str(exe_path),
        ]
    )
    if result != 0:
        return result
    print(f"signature: {signature}")
    print(
        "verify with: python scripts/release_sign.py verify "
        f"{exe_path} <public-key-path>"
    )
    return 0


def command_verify(exe_path: Path, public_key_path: Path, signature_path: Path) -> int:
    if not exe_path.is_file():
        print(f"error: executable not found: {exe_path}", file=sys.stderr)
        return 1
    if not public_key_path.is_file():
        print(f"error: public key not found: {public_key_path}", file=sys.stderr)
        return 1
    if not signature_path.is_file():
        print(f"error: signature not found: {signature_path}", file=sys.stderr)
        return 1

    fields = public_key_path.read_text(encoding="utf-8").strip().split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        print("error: expected an ssh-ed25519 public key file", file=sys.stderr)
        return 1
    allowed_line = f"{SIGNER_IDENTITY} {fields[0]} {fields[1]}\n"

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as allowed:
        allowed.write(allowed_line)
        allowed_path = Path(allowed.name)
    try:
        with exe_path.open("rb") as executable:
            result = subprocess.call(
                [
                    ssh_keygen(),
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_path),
                    "-I",
                    SIGNER_IDENTITY,
                    "-n",
                    NAMESPACE,
                    "-s",
                    str(signature_path),
                ],
                stdin=executable,
            )
    finally:
        allowed_path.unlink(missing_ok=True)
    if result == 0:
        print("signature OK")
    else:
        print("error: signature verification failed", file=sys.stderr)
    return result


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    command = sys.argv[1]
    if command == "keygen" and len(sys.argv) == 3:
        return command_keygen(Path(sys.argv[2]))
    if command == "sign" and len(sys.argv) == 4:
        return command_sign(Path(sys.argv[2]), Path(sys.argv[3]))
    if command == "verify" and len(sys.argv) in (4, 5):
        exe_path = Path(sys.argv[2])
        public_key_path = Path(sys.argv[3])
        signature_path = (
            Path(sys.argv[4]) if len(sys.argv) == 5 else Path(str(exe_path) + ".sig")
        )
        return command_verify(exe_path, public_key_path, signature_path)
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
