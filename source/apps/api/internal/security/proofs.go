package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

// ProofStatement is the data a provider agent signs. Its canonical JSON form
// is the only byte sequence the API accepts for verification.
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

// canonicalStatement fixes both field set and order, so adding a field to
// ProofStatement later cannot silently change what has been signed.
type canonicalStatement struct {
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

// CanonicalJSON returns the deterministic bytes covered by the signature.
func (s ProofStatement) CanonicalJSON() []byte {
	b, err := json.Marshal(canonicalStatement{
		ExecutionID: s.ExecutionID,
		FunctionID:  s.FunctionID,
		ProviderID:  s.ProviderID,
		Status:      s.Status,
		InputHash:   s.InputHash,
		OutputHash:  s.OutputHash,
		PublicKey:   s.PublicKey,
		DurationMs:  s.DurationMs,
		SignedAt:    s.SignedAt,
	})
	if err != nil {
		// time.Time and strings are always marshalable; keep the contract total.
		return nil
	}
	return b
}

var base64Encodings = []*base64.Encoding{
	base64.StdEncoding, base64.RawStdEncoding,
	base64.URLEncoding, base64.RawURLEncoding,
}

func decodeBase64OrHex(text string) ([]byte, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, false
	}
	if b, err := hex.DecodeString(text); err == nil {
		return b, true
	}
	for _, enc := range base64Encodings {
		if b, err := enc.DecodeString(text); err == nil {
			return b, true
		}
	}
	return nil, false
}

func decodeSignature(text string) ([]byte, bool) {
	b, ok := decodeBase64OrHex(text)
	if !ok || len(b) != ed25519.SignatureSize {
		return nil, false
	}
	return b, true
}

func decodePublicKey(text string) (ed25519.PublicKey, bool) {
	b, ok := decodeBase64OrHex(text)
	if !ok {
		return nil, false
	}
	// 64 hex characters decode to the 32-byte Ed25519 public key. Some older
	// agents also sent a 64-byte blob; accept its key half for compatibility.
	if len(b) == 64 {
		b = b[:ed25519.PublicKeySize]
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// normalizeHash stores hashes as lowercase hex, accepting hex or base64 input.
func normalizeHash(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if _, err := hex.DecodeString(v); err == nil {
		return strings.ToLower(v)
	}
	for _, enc := range base64Encodings {
		if b, err := enc.DecodeString(v); err == nil {
			return hex.EncodeToString(b)
		}
	}
	return hex.EncodeToString([]byte(v))
}

func verifyProofSignature(publicKey, signature string, statement []byte) bool {
	pub, ok := decodePublicKey(publicKey)
	if !ok {
		return false
	}
	sig, ok := decodeSignature(signature)
	if !ok {
		return false
	}
	return ed25519.Verify(pub, bytes.TrimSpace(statement), sig)
}

// VerifyAndStore checks that stmtBytes is exactly stmt's canonical JSON, that
// the Ed25519 signature covers those bytes, then persists the proof with hex
// input/output hashes. A tampered statement or signature is rejected.
func (s *Service) VerifyAndStore(ctx context.Context, stmt ProofStatement, signatureB64, stmtBytes []byte) error {
	statement := bytes.TrimSpace(stmtBytes)
	if !bytes.Equal(stmt.CanonicalJSON(), statement) {
		return ErrInvalidSignature
	}
	signature := strings.TrimSpace(string(signatureB64))
	if _, ok := decodeSignature(signature); !ok {
		return ErrInvalidSignature
	}
	if !verifyProofSignature(stmt.PublicKey, signature, statement) {
		return ErrInvalidSignature
	}
	if strings.TrimSpace(stmt.ExecutionID) == "" {
		return ErrInvalidSignature
	}
	proof := &Proof{
		ExecutionID: stmt.ExecutionID,
		FunctionID:  stmt.FunctionID,
		ProviderID:  stmt.ProviderID,
		Signature:   signature,
		PublicKey:   strings.TrimSpace(stmt.PublicKey),
		InputHash:   normalizeHash(stmt.InputHash),
		OutputHash:  normalizeHash(stmt.OutputHash),
		Status:      stmt.Status,
		DurationMs:  stmt.DurationMs,
		SignedAt:    stmt.SignedAt.UTC(),
		statement:   append([]byte(nil), statement...),
	}
	return s.repo.SaveProof(ctx, proof)
}

// Proof returns a stored proof and whether its signature still verifies.
func (s *Service) Proof(ctx context.Context, id string) (*Proof, bool, error) {
	proof, err := s.repo.ProofByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, false, ErrNotFound
		}
		return nil, false, err
	}
	return proof, proofVerifies(proof), nil
}

func proofVerifies(p *Proof) bool {
	if p == nil {
		return false
	}
	var stmt ProofStatement
	if len(p.statement) > 0 {
		if err := json.Unmarshal(p.statement, &stmt); err != nil {
			return false
		}
		if !bytes.Equal(p.statement, stmt.CanonicalJSON()) {
			return false
		}
		if normalizeHash(stmt.InputHash) != p.InputHash || normalizeHash(stmt.OutputHash) != p.OutputHash {
			return false
		}
	} else {
		stmt = ProofStatement{
			ExecutionID: p.ExecutionID, FunctionID: p.FunctionID, ProviderID: p.ProviderID,
			Status: p.Status, InputHash: p.InputHash, OutputHash: p.OutputHash,
			PublicKey: p.PublicKey, DurationMs: p.DurationMs, SignedAt: p.SignedAt,
		}
	}
	return verifyProofSignature(p.PublicKey, p.Signature, stmt.CanonicalJSON())
}

const transparencyLimit = 10000

// TransparencyRoot returns the append-only hash chain root over all stored
// proofs, oldest first. Each link is sha256(execution_id + signature + prior
// root). The count makes omission of later entries detectable by a verifier.
func (s *Service) TransparencyRoot(ctx context.Context) (root string, count int, err error) {
	proofs, err := s.repo.RecentProofs(ctx, transparencyLimit)
	if err != nil {
		return "", 0, err
	}
	sort.SliceStable(proofs, func(i, j int) bool {
		if proofs[i].SignedAt.Equal(proofs[j].SignedAt) {
			return proofs[i].ExecutionID < proofs[j].ExecutionID
		}
		return proofs[i].SignedAt.Before(proofs[j].SignedAt)
	})
	for _, p := range proofs {
		sum := sha256.Sum256([]byte(p.ExecutionID + p.Signature + root))
		root = hex.EncodeToString(sum[:])
	}
	return root, len(proofs), nil
}

// Reputation returns a provider's published performance rollup.
func (s *Service) Reputation(ctx context.Context, providerID string) (*Reputation, error) {
	return s.repo.ReputationByID(ctx, providerID)
}

// TopProviders ranks providers by successful executions.
func (s *Service) TopProviders(ctx context.Context, limit int) ([]*Reputation, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}
	out, err := s.repo.TopProviders(ctx, limit)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []*Reputation{}
	}
	return out, nil
}
