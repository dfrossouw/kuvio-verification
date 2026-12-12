# Manifest

This bundle is a review snapshot of security-relevant material from the Kuvio
platform repository.

- **Source commit:** 13ea637b2e4361d586476debdd7fee50ce41dd93
- **Source branch:** main
- **Generated:** 2026-12-12

## Included files

| Path in this repo | Source path |
| --- | --- |
| `docs/threat-model.md` | `docs/threat-model.md` |
| `docs/verification.md` | `docs/verification.md` |
| `verifier/verify-proof.py` | `scripts/verify-proof.py` |
| `source/apps/api/internal/security/*.go` | `apps/api/internal/security/` |
| `source/apps/api/internal/functions/executor.go` | `apps/api/internal/functions/executor.go` |
| `source/apps/api/internal/platform/authn/*.go` | `apps/api/internal/platform/authn/` |
| `source/apps/provider/internal/agent/proof.go` | `apps/provider/internal/agent/proof.go` |

## Deliberately excluded

Deployment configuration, environment files, credentials, hostnames,
infrastructure identifiers, database migrations, application wiring, and
anything unrelated to the security claims above.

## Refreshing

```bash
./scripts/sync-from-platform.sh /path/to/kuvio
```

The script copies the paths above and rewrites this manifest with the source
commit. Review the diff before pushing: the bundle should only ever contain
the listed categories of material.
