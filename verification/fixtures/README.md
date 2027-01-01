# Sample proof fixture

`sample-proof.json` is a **synthetic** proof created with a deterministic test
key derived from `sha256("kuvio-public-verifier-fixture-v1")`. It is not a
production execution and the key is not registered on Kuvio. Its only purpose
is to let anyone test `verify-proof.py` offline:

```bash
python3 ../verify-proof.py sample-proof.json
# ✓ SIGNATURE VALID
```

Edit one character in the statement or signature and run it again to confirm
the verifier rejects tampered proofs.
