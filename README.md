# Kuvio verification bundle

**Status: private during review.** This repository exists so reviewers can check
Kuvio's security-relevant claims before any of it is published. It is not a
distribution of the Kuvio platform.

Kuvio is a **managed serverless platform**. You cannot run the whole platform
yourself: only the verification material and the security-relevant source are
shared. This bundle contains no deployment configuration, credentials, or
production data.

## What can be verified

1. **Execution proofs** — a provider agent signs a canonical statement with
   Ed25519 covering execution ID, function ID, provider ID, status, duration,
   timestamp, and SHA-256 hashes of input and output.
2. **Sandbox guarantees** — the documented boundaries of the JavaScript,
   Python, and WASM execution adapters.
3. **Threat model** — assets, trust boundaries, implemented controls, and the
   residual risks that are *not* solved yet.

## Quick verification

```bash
# Python (standard library + openssl only)
python3 verifier/verify-proof.py fixtures/proof.json

# Go reference verifier (signature, tamper, wrong-key, hash tests)
cd verifier/go && go test ./...
```

Expected output from the Python verifier:

```
✓ SIGNATURE VALID
  execution: 5f0f0f1e-…
  provider:  9c8d7e6f-…
  status:    success
  duration:  2 ms
```

The fixture uses a **test-only key** derived from a public constant. Never use
it for a real provider node.

## Layout

| Path | Purpose |
| --- | --- |
| `verifier/verify-proof.py` | Offline Python verifier (stdlib + openssl) |
| `verifier/go` | Go reference implementation and tests |
| `fixtures/proof.json` | Signed example (test-only key) |
| `docs/threat-model.md` | Assets, trust boundaries, residual risks |
| `docs/verification.md` | How to audit the system from source |
| `source/` | Mirrored excerpts of security-relevant platform code |
| `MANIFEST.md` | Source snapshot, included files, sync process |
| `SECURITY.md` | Vulnerability reporting policy |

`source/` mirrors the original paths (`source/apps/api/internal/security/…`)
so a reviewer can compare against the platform repository. The excerpts are
for reading: they are part of a larger Go module and do not compile standalone.

## Reporting issues

Email `security@kuvio.dev` with the affected component, reproduction steps, and
impact. Do not open a public issue.

## License

MIT. See [LICENSE](LICENSE).
