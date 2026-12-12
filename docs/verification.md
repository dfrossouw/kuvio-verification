# Independent verification guide

The goal is that a third party can verify Kuvio's security claims from source
without trusting the hosted service.

## 1. Reproduce the build

```bash
git clone <public-repo-url>   # when published
cd kuvio
pnpm install --frozen-lockfile
make test-go
(cd apps/provider && go test ./...)
pnpm typecheck && pnpm build
docker compose up -d --build
```

`docker compose up -d --build` builds the API from `apps/api/Dockerfile` and
the web app from `apps/web/Dockerfile`. Both pin base images by major version;
`go.sum` and `pnpm-lock.yaml` pin dependencies.

## 2. Verify the sandbox

`apps/api/internal/functions/executor_test.go` and
`apps/provider/internal/agent/executor_test.go` demonstrate:

- a handler receives only `input`;
- thrown errors become failed executions, never host access;
- an infinite loop is interrupted by the timeout.

Run: `cd apps/api && go test ./internal/functions -run TestGoja -v`.

## 3. Verify authorization boundaries

`apps/api/internal/app/app_test.go` covers:

- cross-user function access returns 404;
- unauthenticated access returns 401;
- node ownership is required to claim/report jobs;
- overlapping availability windows are rejected.

Run: `cd apps/api && go test ./internal/app -v`.

## 4. Verify execution proofs

Each provider agent signs a canonical JSON statement:

```
{execution_id, function_id, input_hash, output_hash, status, duration_ms, signed_at, provider_id}
```

with its Ed25519 key. The API stores the signature and publishes:

- `GET /api/v1/proofs/{execution_id}` — proof + signer public key,
- `GET /api/v1/proofs/log` — append-only hash chain root.

Offline verification (no Kuvio service required):

```bash
curl -s https://kuvio.dev/api/v1/proofs/EXECUTION_ID > proof.json
python3 scripts/verify-proof.py proof.json
```

The script checks the Ed25519 signature over the canonical statement using only
Python's standard library and `openssl`. It prints execution ID, provider,
status, duration, and input/output hashes. `sdk/cli` agents sign the statement;
`internal/security/proofs.go` verifies it server-side before accepting a job
result. `BASE_URL=https://kuvio.dev ./scripts/test-provider-agent.sh` performs
the complete remote-execution plus proof verification flow.

## 5. Audit surface

Security-relevant packages are intentionally small and have no framework
dependencies beyond `chi`, `pgx`, `goja`, and the crypto standard library:

```
apps/api/internal/platform/authn
apps/api/internal/identity
apps/api/internal/functions/executor.go
apps/api/internal/providers
apps/api/internal/security
apps/provider/internal/agent
```

Issue reports: see [SECURITY.md](../SECURITY.md). The repository stays private
until the public release is approved; these documents describe what will ship.
