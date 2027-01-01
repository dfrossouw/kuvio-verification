# Show HN draft — focused on the technical claim

**Title:** Show HN: Offline-verifiable Ed25519 execution proofs for a community-run serverless network

**Body:**

I built Kuvio (https://kuvio.dev), a managed serverless platform where function
executions can run on contributor-operated nodes and carry Ed25519 proofs you
can check without contacting Kuvio.

The interesting part isn't the pricing — it's the evidence:

- Each provider node registers an Ed25519 key. When it executes a job, it signs
  a canonical statement (execution ID, function ID, provider ID, status,
  input/output SHA-256 hashes, duration, timestamp).
- The API pins each node's key and verifies the signature before accepting a
  result. It publishes proofs at `/api/v1/proofs/{execution_id}` and a
  hash-chain root at `/api/v1/proofs/log`.
- The standalone verifier (`https://kuvio.dev/verification/verify-proof.py`)
  uses only Python's stdlib and `openssl`, makes zero network calls, and is MIT
  licensed alongside the threat model and an explicit residual-risks list.

I also open-sourced the provider app (`kuvio-provider`, Go) — a single binary
with a local dashboard on 127.0.0.1 for setting weekly availability windows,
CPU/memory capacity, max concurrency, and a daily GB-second compute budget.
The agent enforces those limits before claiming work.

Honest caveats, because these matter more than the pitch:

- A proof proves key possession and statement integrity, not correct execution
  or a perfect sandbox. A node could still return a wrong result or keep a copy
  of the input. Functions with secret bindings never leave the platform.
- JavaScript memory is not hard-capped (goja); Python is disabled by default and
  is not a sandbox. All of this is written up in `RESIDUAL-RISKS.md`.
- At $0.000012/GB-s with a 70% provider share, provider cash earnings are tiny
  today (~$0.00000105 for a 1s, 128MB run). Participation is framed around
  signed work, ledger credit, and founding-node status, not income.
- New accounts get $2 in free credits so you can deploy, execute, and verify a
  proof without a card.

Would love technical critique on the proof format, threat model, and sandbox
boundaries. The verifier and threat model are at https://kuvio.dev/verification/.
