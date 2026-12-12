# Fixtures

`proof.json` is a signed example produced by
`verifier/go/cmd/genfixture`. It uses a **test-only key** derived from the
public constant `kuvio-verification-fixture-key`. It must never be used by a
real provider node.

```bash
cd verifier/go
go run ./cmd/genfixture ../../fixtures/proof.json
python3 ../../verifier/verify-proof.py ../../fixtures/proof.json
```
