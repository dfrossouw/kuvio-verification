package security

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func testService() (*Service, *MemoryRepository) {
	repo := NewMemoryRepository()
	return NewService(repo, []byte("test-jwt-secret")), repo
}

func hexHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func signedStatementAt(t *testing.T, outputHash string, signedAt time.Time) (ProofStatement, []byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stmt := ProofStatement{
		ExecutionID: uuid.NewString(),
		FunctionID:  uuid.NewString(),
		ProviderID:  uuid.NewString(),
		Status:      "success",
		InputHash:   hexHash("input"),
		OutputHash:  outputHash,
		PublicKey:   base64.StdEncoding.EncodeToString(pub),
		DurationMs:  42,
		SignedAt:    signedAt,
	}
	statement := stmt.CanonicalJSON()
	signature := ed25519.Sign(priv, statement)
	return stmt, statement, []byte(base64.StdEncoding.EncodeToString(signature))
}

func signedStatement(t *testing.T, outputHash string) (ProofStatement, []byte, []byte) {
	return signedStatementAt(t, outputHash, time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
}

func TestVerifyAndStoreProof(t *testing.T) {
	ctx := context.Background()
	svc, _ := testService()

	stmt, statement, signature := signedStatement(t, hexHash("output"))
	if err := svc.VerifyAndStore(ctx, stmt, signature, statement); err != nil {
		t.Fatalf("VerifyAndStore: %v", err)
	}
	proof, verified, err := svc.Proof(ctx, stmt.ExecutionID)
	if err != nil {
		t.Fatalf("Proof: %v", err)
	}
	if !verified {
		t.Fatal("stored proof did not verify")
	}
	if proof.InputHash != stmt.InputHash || proof.OutputHash != stmt.OutputHash {
		t.Fatalf("hash mismatch: got %s/%s", proof.InputHash, proof.OutputHash)
	}
	if proof.PublicKey != stmt.PublicKey || proof.DurationMs != stmt.DurationMs {
		t.Fatal("proof metadata not preserved")
	}

	// A tampered output hash must be rejected even with the original signature.
	tampered := stmt
	tampered.OutputHash = hexHash("tampered")
	if err := svc.VerifyAndStore(ctx, tampered, signature, statement); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered statement: got %v, want ErrInvalidSignature", err)
	}
	// Re-signing tampered bytes also fails because they are not canonical for stmt.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSig := ed25519.Sign(priv, tampered.CanonicalJSON())
	if err := svc.VerifyAndStore(ctx, stmt, []byte(base64.StdEncoding.EncodeToString(otherSig)), statement); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("foreign signature: got %v, want ErrInvalidSignature", err)
	}
}

func TestIssueAuthenticateRevokeToken(t *testing.T) {
	ctx := context.Background()
	svc, repo := testService()
	userID := uuid.NewString()

	plaintext, token, err := svc.IssueToken(ctx, userID, "CI", "provider:read, functions:read, provider:read")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if len(plaintext) != len(tokenPrefix)+43 {
		t.Fatalf("unexpected plaintext length: %d", len(plaintext))
	}
	if token.Prefix != plaintext[:16] || token.TokenHash != hashToken(plaintext) {
		t.Fatal("prefix/hash mismatch")
	}
	if token.Scopes != "functions:read,provider:read" {
		t.Fatalf("unexpected canonical scopes: %q", token.Scopes)
	}

	stored, err := repo.FindByPrefix(ctx, token.Prefix)
	if err != nil {
		t.Fatalf("FindByPrefix: %v", err)
	}
	if stored.TokenHash == plaintext {
		t.Fatal("plaintext persisted")
	}

	authed, err := svc.AuthenticateToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("AuthenticateToken: %v", err)
	}
	if authed.UserID != userID || authed.LastUsed == nil {
		t.Fatal("authentication did not resolve owner or record use")
	}
	if _, err := svc.AuthenticateToken(ctx, "kuvio_not-a-real-token"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("invalid token: got %v", err)
	}
	if _, _, err := svc.IssueToken(ctx, userID, "bad", "functions:delete"); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("invalid scope: got %v", err)
	}

	if err := svc.Revoke(ctx, userID, token.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.AuthenticateToken(ctx, plaintext); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("revoked token: got %v", err)
	}
	list, err := svc.List(ctx, userID)
	if err != nil || len(list) != 1 || list[0].RevokedAt == nil {
		t.Fatalf("List after revoke: %v %+v", err, list)
	}
}

func TestTransparencyRootChangesWithProof(t *testing.T) {
	ctx := context.Background()
	svc, _ := testService()

	root0, count0, err := svc.TransparencyRoot(ctx)
	if err != nil || count0 != 0 || root0 != "" {
		t.Fatalf("empty log: root=%q count=%d err=%v", root0, count0, err)
	}
	stmt1, bytes1, sig1 := signedStatement(t, hexHash("out-1"))
	if err := svc.VerifyAndStore(ctx, stmt1, sig1, bytes1); err != nil {
		t.Fatal(err)
	}
	root1, count1, err := svc.TransparencyRoot(ctx)
	if err != nil || count1 != 1 || root1 == root0 {
		t.Fatalf("first proof: root=%q count=%d err=%v", root1, count1, err)
	}
	stmt2, bytes2, sig2 := signedStatementAt(t, hexHash("out-2"), stmt1.SignedAt.Add(time.Second))
	if err := svc.VerifyAndStore(ctx, stmt2, sig2, bytes2); err != nil {
		t.Fatal(err)
	}
	root2, count2, err := svc.TransparencyRoot(ctx)
	if err != nil || count2 != 2 || root2 == root1 {
		t.Fatalf("second proof: root=%q count=%d err=%v", root2, count2, err)
	}
}
