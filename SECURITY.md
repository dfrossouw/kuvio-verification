# Security policy

Kuvio is being prepared for public open-source release. The repository is
currently **private**; this policy describes how to report issues and how to
independently verify the security-sensitive parts once published.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Email
`security@kuvio.dev` with:

- affected component and version/commit,
- reproduction steps or a proof-of-concept,
- impact and suggested mitigation.

You should receive an acknowledgement within 72 hours. We will coordinate a
fix and disclosure timeline with you before publishing details.

## Independent verification

The security-relevant code is deliberately isolated so it can be audited
without deploying the platform:

- `apps/api/internal/platform/authn` — JWT issuance/verification and role
  middleware.
- `apps/api/internal/identity` — password hashing (bcrypt) and account data.
- `apps/api/internal/functions/executor.go` — sandbox contract and timeouts.
- `apps/api/internal/providers` — node ownership and availability rules.
- `apps/api/internal/security` — API tokens, audit log, execution proofs and
  the append-only transparency log (when enabled).
- `apps/provider/internal/agent` — local execution and proof signing.

See [threat model](docs/threat-model.md) and
[verification guide](docs/verification.md) for the trust boundaries,
cryptographic choices, and commands anyone can run to check a proof.

## Safe testing

Use `ALLOW_MEMORY_DB=true` for local security experiments. Never test against
production without written permission. Test accounts created by the e2e suite
are clearly labelled and contain no real user data.

## Supported versions

Security fixes are applied to the latest commit on the deploy branch and to
the most recent published CLI release.
