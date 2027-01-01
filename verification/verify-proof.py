#!/usr/bin/env python3
"""Independently verify a Kuvio provider execution proof.

Usage:
  python3 verify-proof.py proof.json

Published at https://kuvio.dev/verification/verify-proof.py under the MIT License.

The JSON file must contain a canonical `statement` (string or object), a
`signature` (base64 or hex), and a `public_key` (base64 Ed25519 key). Nothing
in this script talks to Kuvio: it uses only Python's standard library and the
system `openssl` binary.
"""
import base64
import binascii
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# SPKI header for a raw 32-byte Ed25519 public key.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def decode(value: str) -> bytes:
    value = value.strip()
    for decoder in (base64.b64decode, base64.urlsafe_b64decode, binascii.unhexlify):
        try:
            return decoder(value + "=" * (-len(value) % 4) if decoder is not base64.b64decode else value)
        except Exception:
            continue
    raise ValueError("signature must be base64 or hex")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify-proof.py proof.json", file=sys.stderr)
        return 2
    data = json.loads(Path(sys.argv[1]).read_text())
    statement = data.get("statement")
    if isinstance(statement, str):
        statement_bytes = statement.strip().encode()
    elif isinstance(statement, dict):
        # Re-serialize in the API's canonical field order.
        fields = ["execution_id", "function_id", "provider_id", "status", "input_hash",
                  "output_hash", "public_key", "duration_ms", "signed_at"]
        statement_bytes = json.dumps({k: statement[k] for k in fields if k in statement},
                                     separators=(",", ":")).encode()
    else:
        raise ValueError("proof is missing a statement")
    signature = decode(data["signature"])
    key = decode(data["public_key"])
    if len(key) != 32:
        raise ValueError("public_key must be a 32-byte Ed25519 key")
    pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(SPKI_PREFIX + key) + b"-----END PUBLIC KEY-----\n"

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "statement.bin").write_bytes(statement_bytes)
        (d / "sig.bin").write_bytes(signature)
        (d / "key.pem").write_bytes(pem)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(d / "key.pem"),
             "-sigfile", str(d / "sig.bin"), "-in", str(d / "statement.bin")],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print("✗ SIGNATURE INVALID")
            print(result.stderr.strip(), file=sys.stderr)
            return 1
    statement_obj = json.loads(statement_bytes)
    print("✓ SIGNATURE VALID")
    print("  execution:", statement_obj.get("execution_id"))
    print("  provider: ", statement_obj.get("provider_id"))
    print("  status:   ", statement_obj.get("status"))
    print("  duration: ", statement_obj.get("duration_ms"), "ms")
    print("  input:    ", statement_obj.get("input_hash"))
    print("  output:   ", statement_obj.get("output_hash"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
