// Command genfixture regenerates fixtures/proof.json using a TEST-ONLY key.
// The key is derived from a public constant and must never be used for real
// provider nodes.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	proofverify "github.com/dfrossouw/kuvio-verification/verifier/go"
)

func main() {
	seed := sha256.Sum256([]byte("kuvio-verification-fixture-key"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))

	stmt := proofverify.Statement{
		ExecutionID: "5f0f0f1e-1111-4c4c-8aaa-0123456789ab",
		FunctionID:  "7a1b2c3d-2222-4d4d-9bbb-abcdefabcdef",
		ProviderID:  "9c8d7e6f-3333-4e4e-8ccc-1234567890ab",
		Status:      "success",
		InputHash:   proofverify.HashHex([]byte(`{"n":21}`)),
		OutputHash:  proofverify.HashHex([]byte(`{"n":42}`)),
		PublicKey:   pub,
		DurationMs:  2,
		SignedAt:    time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC),
	}
	canonical, err := stmt.CanonicalJSON()
	if err != nil {
		panic(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
	out := map[string]string{
		"statement":  string(canonical),
		"signature":  sig,
		"public_key": pub,
	}
	path := filepath.Join("..", "..", "fixtures", "proof.json")
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	file, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer file.Close()
	enc := json.NewEncoder(file)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
