# Kuvio verification bundle

Open-source material for checking Kuvio execution proofs without trusting or
contacting Kuvio.

Public repository: https://github.com/dfrossouw/kuvio-verification

Everything here is MIT licensed and uses only Python's
standard library plus the system `openssl` binary — no Kuvio SDK, no network
calls, no third-party packages.

| File | Purpose |
| --- | --- |
| `verify-proof.py` | Offline Ed25519 signature verifier for a proof JSON file |
| `THREAT-MODEL.md` | Assets, trust boundaries, controls in code, and known residual risks |
| `RESIDUAL-RISKS.md` | Standalone summary of what proofs and sandboxing do **not** protect |
| `fixtures/sample-proof.json` | Synthetic signed proof for testing the verifier offline |
| `LICENSE` | MIT License |

## Verify an execution proof offline

Fetch a proof from the public API (or receive one from a provider):

```bash
curl -fsSL https://kuvio.dev/api/v1/proofs/EXECUTION_ID > proof.json
curl -fsSL https://kuvio.dev/verification/verify-proof.py > verify-proof.py
python3 verify-proof.py proof.json
```

Expected output for a valid, untampered proof:

```
✓ SIGNATURE VALID
  execution: 1523e855-…
  provider:  edd18616-…
  status:    success
  duration:  2 ms
  input:     21425da5…
  output:    2992c9e8…
```

Test the verifier with the bundled fixture (no network required):

```bash
python3 verify-proof.py fixtures/sample-proof.json
```

Then tamper with a byte in `fixtures/sample-proof.json` and run it again — the
verifier exits non-zero with `✗ SIGNATURE INVALID`.

## What a proof proves

- The holder of the registered Ed25519 key signed exactly this statement.
- The statement was not altered afterwards; any change breaks the signature.
- `input_hash` and `output_hash` are SHA-256 hashes that can be recomputed from
  the input and output you observed independently.

## What a proof does not prove

A signature attests authorship, not correct execution or perfect sandbox
isolation. A provider machine can see function inputs and outputs and could
return a wrong result. Read [RESIDUAL-RISKS.md](RESIDUAL-RISKS.md) and
[THREAT-MODEL.md](THREAT-MODEL.md) for the full disclosure.

## Transparency log

`GET https://kuvio.dev/api/v1/proofs/log` returns a hash-chain root and count
over stored proofs. Pin the root periodically to detect retroactive changes to
the proof set.
