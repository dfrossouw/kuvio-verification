# Source excerpts

These files are mirrored from the Kuvio platform repository at the paths shown
below. They exist for audit only.

```
source/apps/api/internal/security/          → apps/api/internal/security/
source/apps/api/internal/functions/executor.go
source/apps/api/internal/platform/authn/    → apps/api/internal/platform/authn/
source/apps/provider/internal/agent/proof.go
```

Notes for reviewers:

- The excerpts are part of a larger Go module. They reference sibling
  packages and will not compile standalone; use the verifier in
  `verifier/go` for runnable checks.
- `security/` contains JWT-independent token hashing, audit logging, proof
  verification, and the transparency root.
- `authn/jwt.go` contains token issuance/verification and role middleware.
  Secrets are read from the environment and never appear in source.
- `functions/executor.go` is the JavaScript sandbox adapter (no host objects,
  interrupt-based timeout).
- `provider/agent/proof.go` is the agent-side statement canonicalization and
  signing code.

If a file here and the platform repository disagree, the platform repository
at the manifest commit is authoritative.
