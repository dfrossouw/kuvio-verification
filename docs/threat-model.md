# Threat model

This document is written to be auditable independently of the Kuvio hosted
service. It describes assets, trust boundaries, and the controls implemented
in the code. It is intentionally concrete about what is **not** protected yet.

## Assets

1. User accounts and sessions (email, password hash, JWTs).
2. Deployed function code and inputs/outputs.
3. Provider identity, node registration, and earnings ledger.
4. Secrets and KV data stored on behalf of users.
5. Platform signing keys and the proof/transparency log.

## Trust boundaries

| Boundary | Crossing | Control |
| --- | --- | --- |
| Browser → API | HTTPS (Caddy terminates TLS) | JWT bearer tokens, role middleware, CORS allowlist |
| Client → function execution | `/api/v1/functions/:id/execute` | Ownership check, JSON body limit, quota/rate limit |
| API → guest code | Interpreter sandbox | No host objects, no filesystem/network APIs, interrupt timeout, memory/time limits |
| API → provider agent | Node registry + job claim | Token-scoped node ownership, heartbeat freshness (2 min), atomic claim (`SKIP LOCKED`) |
| Provider agent → guest code | Local interpreter | Same sandbox contract; proof signed with agent's Ed25519 key (planned shipped control) |
| User → secrets | Secrets API | AES-256-GCM encryption; plaintext never returned after write |
| Admin → platform | Admin role | Separate role check on `/admin/*`; all actions written to audit log |

## Controls in code

- **Passwords:** bcrypt (`golang.org/x/crypto/bcrypt`), default cost.
- **Sessions:** HS256 JWTs with `sub`, `email`, `role`, `token_type`, `exp`;
  separate access/refresh types; refresh requires the refresh token type.
- **Authorization:** node and function ownership is checked against the
  authenticated subject, never against a client-supplied user ID.
- **Sandbox:** guest JavaScript runs with no host objects beyond `input`;
  `vm.Interrupt` enforces the timeout; output must be JSON-serializable.
- **Job queue:** claims are atomic in Postgres with `FOR UPDATE … SKIP LOCKED`,
  so two agents cannot execute the same job.
- **Auditability:** every execution is persisted with status, duration, cost,
  input, output, and (when enabled) a signed proof.

## Known residual risks (honest disclosure)

- The JavaScript sandbox is a language-level interpreter boundary, **not**
  OS-level isolation. A interpreter vulnerability could escape. gVisor/container
  isolation for provider nodes is on the roadmap.
- JWT sessions are stateless: logout discards the token client-side; tokens
  remain valid until expiry. Use short access TTLs and rotate `JWT_SECRET`.
- Rate limiting is in-process; multiple replicas require Redis (roadmap).
- Withdrawal settlement is a ledger entry in v1; no real payout rails are
  connected yet.
- The API image runs as root today; hardening (non-root user, seccomp,
  read-only rootfs) is tracked in the roadmap.
- SSO/WebAuthn and formal compliance (SOC2) are organizational/integration
  work, not code features we claim to have completed.

## Verification

Anyone can review the code and run the automated checks without production
access. See [verification guide](verification.md).
