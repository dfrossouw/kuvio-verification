package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ProofStatement mirrors security.ProofStatement in apps/api. Its canonical
// JSON is the only byte sequence covered by the signature.
type ProofStatement struct {
	ExecutionID string    `json:"execution_id"`
	FunctionID  string    `json:"function_id"`
	ProviderID  string    `json:"provider_id"`
	Status      string    `json:"status"`
	InputHash   string    `json:"input_hash"`
	OutputHash  string    `json:"output_hash"`
	PublicKey   string    `json:"public_key"`
	DurationMs  int       `json:"duration_ms"`
	SignedAt    time.Time `json:"signed_at"`
}

func (s ProofStatement) CanonicalJSON() []byte {
	b, err := json.Marshal(s)
	if err != nil {
		return nil
	}
	return b
}

// KeyPath returns the agent's Ed25519 private key location (0600).
func KeyPath() string {
	if v := os.Getenv("KUVIO_KEY"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kuvio", "provider.key")
}

// LoadOrCreateKey returns the private key and its base64 public key.
func LoadOrCreateKey() (ed25519.PrivateKey, string, error) {
	path := KeyPath()
	if data, err := os.ReadFile(path); err == nil {
		if len(data) != ed25519.PrivateKeySize {
			return nil, "", fmt.Errorf("invalid provider key at %s", path)
		}
		priv := ed25519.PrivateKey(data)
		pub := priv.Public().(ed25519.PublicKey)
		return priv, base64.StdEncoding.EncodeToString(pub), nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		return nil, "", err
	}
	return priv, base64.StdEncoding.EncodeToString(pub), nil
}

// SignProof builds and signs a statement for a completed job.
func SignProof(priv ed25519.PrivateKey, publicKeyB64, executionID, functionID, providerID, status, input, output string, durationMs int) (statementJSON string, signatureB64 string, err error) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	stmt := ProofStatement{
		ExecutionID: executionID, FunctionID: functionID, ProviderID: providerID,
		Status: status, InputHash: sum(input), OutputHash: sum(output),
		PublicKey: publicKeyB64, DurationMs: durationMs, SignedAt: time.Now().UTC(),
	}
	bytes := stmt.CanonicalJSON()
	sig := ed25519.Sign(priv, bytes)
	return string(bytes), base64.StdEncoding.EncodeToString(sig), nil
}
