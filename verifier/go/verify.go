// Package proofverify checks Kuvio provider execution proofs without any
// dependency on the Kuvio platform.
//
// A proof is an Ed25519 signature over the canonical JSON encoding of a
// Statement. The statement binds the execution identity, provider identity,
// status, duration, timestamp, and SHA-256 hashes of the input and output.
package proofverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalidSignature is returned when the signature does not verify over the
// supplied statement bytes.
var ErrInvalidSignature = errors.New("invalid execution proof signature")

// Statement mirrors the canonical statement signed by Kuvio provider agents.
// Field order is significant: json.Marshal emits fields in declaration order,
// and the signature covers those exact bytes.
type Statement struct {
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

// CanonicalJSON returns the exact bytes covered by the signature.
func (s Statement) CanonicalJSON() ([]byte, error) {
	return json.Marshal(s)
}

// PublicKeyBytes decodes a base64 Ed25519 public key. A 64-byte value is
// accepted for compatibility and truncated to its key half.
func PublicKeyBytes(encoded string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("public key must be base64: %w", err)
	}
	if len(b) == ed25519.PrivateKeySize {
		b = b[:ed25519.PublicKeySize]
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}

// SignatureBytes decodes a base64 signature.
func SignatureBytes(encoded string) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("signature must be base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
	}
	return sig, nil
}

// Verify checks the signature over statement. The public key is taken from
// publicKeyB64 (the same value carried inside the statement).
func Verify(statement []byte, signatureB64, publicKeyB64 string) error {
	pub, err := PublicKeyBytes(publicKeyB64)
	if err != nil {
		return err
	}
	sig, err := SignatureBytes(signatureB64)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, bytes.TrimSpace(statement), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyStatement decodes a Statement, recomputes its canonical bytes, and
// verifies the signature. It fails if the supplied statement is not canonical.
func VerifyStatement(stmt Statement, signatureB64 string) error {
	canonical, err := stmt.CanonicalJSON()
	if err != nil {
		return err
	}
	return Verify(canonical, signatureB64, stmt.PublicKey)
}

// HashHex is the SHA-256 hex digest used for input_hash / output_hash.
func HashHex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
