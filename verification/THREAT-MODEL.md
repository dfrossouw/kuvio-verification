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
| Browser → API | HTTPS (Caddy terminates TLS) | JWT bearer tokens revocable per account, role middleware, CORS allowlist, per-IP and per-account login throttle |
| Client → function execution | `/api/v1/functions/:id/execute` | Ownership check, JSON body limit, global per-IP limit, monthly budget gate (fails closed), prepaid hold, platform concurrency cap |
| Public caller → trigger | `/api/v1/invoke/...` | Per-trigger rate limit (120/min); the owner pays, so this bounds spend |
| API → guest code (platform) | goja (JavaScript) in-process | No host objects except `input` and bound `env`; interrupt timeout; output capped at 1 MB |
| API → guest code (WASM) | wazero WASI module | Linear memory capped at `memory_limit_mb`; output capped; no filesystem or network |
| API → guest code (Python) | Host subprocess | **Disabled unless `PYTHON_PATH` is set.** Isolated mode, empty environment, secrets via stdin. Not a sandbox: see residual risks |
| API → provider agent | Node registry + job claim | Token-scoped node ownership, heartbeat freshness (2 min), atomic claim (`SKIP LOCKED`) |
| Provider agent → API | Result report | Signed Ed25519 proof bound to the execution, the reported status and output hash, the provider, and the **key pinned at node registration**; duration clamped to the function timeout |
| API → secrets | Secrets API and bindings | AES-256-GCM with a key separate from `JWT_SECRET`; secrets are injected only into platform runs and never sent to provider nodes |
| User → secrets | Secrets API | Plaintext never returned after write; list responses contain names only |
| Admin → platform | Admin role | Role check on `/admin/*` and admin-only grants; all actions written to audit log |

## Controls in code

- **Startup validation:** the API refuses to start without a `JWT_SECRET` of at
  least 32 characters that is not a known placeholder, and without a separate
  `SECRETS_KEY` outside memory mode. Compose refuses to start when secrets are unset.
- **Passwords:** bcrypt; length 8–72 bytes (bcrypt truncates beyond 72).
- **Sessions:** HS256 JWTs carrying a per-account `ver`. Logout (with the refresh
  token) and password change increment the account version, so every earlier
  access and refresh token fails on the next request. The middleware checks the
  version on every request.
- **Brute force:** login and register are limited to 30 attempts per minute per
  client IP and per account email.
- **Client addresses:** `X-Forwarded-For` is trusted only for the number of
  proxies declared in `TRUSTED_PROXY_HOPS`. Entries added by clients are ignored.
- **Authorization:** node and function ownership is checked against the
  authenticated subject, never a client-supplied user ID.
- **Budgets:** each execution is checked against the owner's monthly budget
  using its maximum possible cost. Budget lookup failures refuse the execution.
- **Billing:** the reported duration is clamped to the function timeout before
  pricing. Failed runs are metered on both paths. Providers are credited only
  for successful work their own node performed.
- **Withdrawals:** the availability check and the insert run in one transaction
  under a per-provider advisory lock, so concurrent requests cannot overspend.
- **Response headers:** the API sends `Content-Security-Policy: default-src 'none'`
  and `Cache-Control: no-store`. The console sends a CSP that allows scripts only
  from its own origin. The API docs page loads Redoc with Subresource Integrity.
- **Auditability:** every execution is persisted with status, duration, cost,
  input, output, and (when enabled) a signed proof.

## Known residual risks (honest disclosure)

- **JavaScript memory is not capped.** goja has no allocation limit. Concurrency
  is capped (64 concurrent platform runs), but a single run can still allocate
  heavily until its timeout. Hard memory isolation needs a process or container
  boundary, which is on the roadmap.
- **Python is not a sandbox.** When enabled it has host filesystem and network
  access. Keep `PYTHON_PATH` unset in production unless every deployed function
  is trusted code.
- **Provider nodes run customer code on the provider's machine.** Inputs and
  outputs are visible to the provider, and the goja interpreter runs in the
  provider's process. Customers should not send data they cannot share with a
  provider. Functions with secret bindings are never sent to nodes.
- **Proofs prove key possession, not correct execution.** A node that holds its
  registered key can still return a wrong result. Redundant execution and
  spot-checks are on the roadmap.
- **Refresh tokens are not rotated per use** and there is no reuse detection.
  A stolen refresh token stays usable until the account's sessions are revoked
  (logout or password change) or it expires after 30 days.
- **Tokens are stored in `localStorage`.** A script injected into the console
  could read them. The console's CSP blocks inline and third-party scripts, but
  moving tokens to httpOnly cookies is not done.
- **Rate limiting is per process unless Redis is configured.** The Redis limiter
  falls back to an in-process counter when Redis is unreachable.
- **Withdrawal settlement is a ledger entry**; no bank or Lightning rail is
  connected, so withdrawals are not paid out automatically.
- **Email delivery is required for verification.** When `RESEND_API_KEY` is
  unset, verification email and password reset endpoints return 503, and
  money-moving or provider-capacity endpoints are gated behind a verified
  account. Deploying and executing functions remains available within the
  account's prepaid credit balance so the quickstart works without a card.
- **Not implemented:** SSO/WebAuthn and formal compliance (SOC 2) are not
  claimed as done.
- **Environment variables are plaintext.** Team environments are configuration
  storage and are not injected into functions. Use secrets for credentials.

## Verification

Anyone can review the code and run the automated checks without production
access. See [verification guide](verification.md).
