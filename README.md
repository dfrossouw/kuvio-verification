# kuvio-provider & Kuvio verification bundle

Public repository: https://github.com/dfrossouw/kuvio-verification

Open-source provider app and offline proof verifier for [Kuvio](https://kuvio.dev),
a managed serverless platform with contributor-operated compute capacity and
independently checkable Ed25519 execution proofs.

Everything in this repository is MIT licensed. The hosted platform itself is
not distributed for self-hosting.

## What's here

| Path | Purpose |
| --- | --- |
| `provider/` | `kuvio-provider` — local web app + headless agent (Go 1.26+) |
| `verification/` | Offline Ed25519 proof verifier, threat model, residual risks, signed fixture |
| `SECURITY.md` | Vulnerability disclosure policy |
| `CODE_OF_CONDUCT.md` | Community guidelines |
| `SBOM.json` | Go module inventory for `provider/` |
| `SHOW_HN.md` | Draft technical launch post |

## Install the provider app

```bash
curl -fsSL https://kuvio.dev/install.sh | sh
kuvio-provider app
```

Or build from source:

```bash
cd provider && go build -o kuvio-provider ./cmd/kuvio-provider
./kuvio-provider app
```

The app binds to `127.0.0.1:8484`, uses a per-run local session token, and lets
you connect an account, set weekly availability windows, cap CPU/memory,
concurrency, and a daily GB-second compute budget, start/stop the node, and run
diagnostics. `kuvio-provider run` remains available for headless services.

## Verify an execution proof offline

```bash
curl -fsSL https://kuvio.dev/api/v1/proofs/EXECUTION_ID > proof.json
python3 verification/verify-proof.py proof.json
```

Or use the bundled synthetic fixture (no network required):

```bash
python3 verification/verify-proof.py verification/fixtures/sample-proof.json
# ✓ SIGNATURE VALID
```

Uses only Python's standard library and `openssl`. See
`verification/README.md`, `verification/THREAT-MODEL.md`, and
`verification/RESIDUAL-RISKS.md` for what is and isn't proven.

## Honest notes

- A proof proves key possession and statement integrity, **not** correct
  execution or perfect sandbox isolation. Read `verification/RESIDUAL-RISKS.md`.
- At $0.000012/GB-s with a 70% provider compute share, early provider
  participation is about signed work, ledger credit, and founding-node status,
  not spare-hardware income. Cash settlement rails are not connected yet.

## Build the public bundle

`scripts/prepare-public-release.sh` in the platform source repo assembles this
bundle, rewrites the Go module path to
`github.com/dfrossouw/kuvio-verification/provider`, generates an SBOM, and
fails if any production IP, VM identity, or secret is detected.
