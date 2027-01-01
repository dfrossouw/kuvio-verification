# Security policy

## Supported scope

The following are in scope for vulnerability reports:

- `provider/` — the `kuvio-provider` agent and embedded local dashboard
- `verification/` — the offline proof verifier and its documentation
- `https://kuvio.dev` — the hosted console, API, and published verification assets

The hosted platform is a managed service; do not deploy it from this repository.

## Reporting a vulnerability

Email **security@kuvio.dev** with:

- a description of the issue and the affected component/version,
- reproduction steps or a minimal proof of concept,
- the potential impact and any suggested remediation.

Please do not open a public issue for an unpatched vulnerability. We will
acknowledge reports within 3 business days and coordinate disclosure once a fix
is deployed.

## Out of scope

- Social engineering or attempts against operator accounts
- Denial of service by volume
- Issues already disclosed in `verification/RESIDUAL-RISKS.md` (for example,
  JavaScript memory is not hard-capped, Python is not a sandbox when enabled,
  and a proof does not attest correct execution)

## Responsible testing

Use your own account and your own provider node. Do not access other users'
data or disrupt the hosted service.
