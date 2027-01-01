# Residual risks

Kuvio publishes signed execution proofs and a threat model. These are the known
limits of those controls today. We list them plainly so outsiders can judge the
system on evidence rather than marketing claims.

## Proofs prove key possession, not correct execution

A proof is an Ed25519 signature over a canonical statement containing the
execution ID, function ID, provider ID, status, input hash, output hash,
duration, and timestamp.

- A node holding its registered key can sign a false result. Proofs do **not**
  attest that the returned output matches the input under the function's code.
- Redundant execution and spot-checks are on the roadmap; they are not shipped.
- `GET /api/v1/proofs/log` publishes a hash-chain root over stored proofs so
  retroactive edits to the proof set can be detected by pinning roots, but a
  root alone cannot prove a past result was correct.

## Provider machines see customer inputs and outputs

- Functions with secret bindings never reach a provider node; they execute on
  the platform instead.
- All other inputs and outputs are visible to the provider running the node.
  Do not send data you cannot share with a provider.
- The guest interpreter runs inside the provider's process, not in an isolated
  container on that machine.

## Sandbox limitations

- **JavaScript memory is not capped.** goja has no allocation limit. Platform
  concurrency is capped (64 concurrent runs), but a single run can allocate
  heavily until its timeout. Hard memory isolation needs a process or container
  boundary.
- **Python is not a sandbox.** When `PYTHON_PATH` is set it has host filesystem
  and network access. It is disabled by default and must stay unset in
  production unless every deployed function is trusted code.
- WASM (wazero WASI) has linear memory capped at `memory_limit_mb` and no
  filesystem or network access.

## Account and session limits

- Refresh tokens are not rotated per use and there is no reuse detection. A
  stolen refresh token stays usable until the account's sessions are revoked
  (logout or password change) or it expires after 30 days.
- Session tokens are stored in `localStorage` in the hosted console. The CSP
  blocks inline and third-party scripts, but moving tokens to httpOnly cookies
  is not done.
- Email delivery is required for email verification and password reset. When
  `RESEND_API_KEY` is unset those endpoints return 503, and withdrawals /
  payout destinations are gated behind verification. Deploy, execute, card
  top-ups, and provider node registration remain available: execution is
  bounded by prepaid credits and provider results by signed Ed25519 proofs.
- SSO/WebAuthn and formal compliance (SOC 2) are not implemented.

## Platform operations

- Rate limiting is per process unless Redis is configured; the limiter falls
  back to an in-process counter when Redis is unreachable.
- Withdrawal settlement is a ledger entry. No bank or Lightning payout rail is
  connected, so withdrawals are not paid out automatically.
- Team environments are plaintext configuration storage and are not injected
  into functions. Use encrypted secrets for credentials.

See [THREAT-MODEL.md](THREAT-MODEL.md) for the full control matrix and
[README.md](README.md) for the offline verifier.
