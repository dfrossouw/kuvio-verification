# kuvio-provider

Local app and headless agent for [Kuvio](https://kuvio.dev).

```bash
go build -o kuvio-provider ./cmd/kuvio-provider
./kuvio-provider app
```

`kuvio-provider app` opens a loopback dashboard at `http://127.0.0.1:8484` for
connecting an account, setting weekly availability windows, capping CPU/memory,
concurrency, and a daily GB-second budget, starting/stopping the node, and
running diagnostics. `kuvio-provider run --verbose` runs headlessly.

Install prebuilt checksum-verified binaries with:

```bash
curl -fsSL https://kuvio.dev/install.sh | sh
```

See ../README.md and ../verification/ in the repository root.
