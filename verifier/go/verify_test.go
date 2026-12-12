package proofverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"
)

func fixtureKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("kuvio-verification-fixture-key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func fixtureStatement() Statement {
	return Statement{
		ExecutionID: "5f0f0f1e-1111-4c4c-8aaa-0123456789ab",
		FunctionID:  "7a1b2c3d-2222-4d4d-9bbb-abcdefabcdef",
		ProviderID:  "9c8d7e6f-3333-4e4e-8ccc-1234567890ab",
		Status:      "success",
		InputHash:   HashHex([]byte(`{"n":21}`)),
		OutputHash:  HashHex([]byte(`{"n":42}`)),
		DurationMs:  2,
		SignedAt:    time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC),
	}
}

func TestVerifyRoundTrip(t *testing.T) {
	priv := fixtureKey()
	stmt := fixtureStatement()
	stmt.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))

	canonical, err := stmt.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))

	if err := Verify(canonical, sig, stmt.PublicKey); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
	if err := VerifyStatement(stmt, sig); err != nil {
		t.Fatalf("VerifyStatement rejected a valid proof: %v", err)
	}
}

func TestTamperedStatementFails(t *testing.T) {
	priv := fixtureKey()
	stmt := fixtureStatement()
	stmt.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	canonical, _ := stmt.CanonicalJSON()
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))

	tampered := bytes.Replace(canonical, []byte(`"success"`), []byte(`"failed"`), 1)
	if err := Verify(tampered, sig, stmt.PublicKey); err == nil {
		t.Fatal("tampered statement verified")
	}
}

func TestWrongKeyFails(t *testing.T) {
	priv := fixtureKey()
	stmt := fixtureStatement()
	stmt.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	canonical, _ := stmt.CanonicalJSON()
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))

	other := sha256.Sum256([]byte("another key"))
	otherPub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(other[:]).Public().(ed25519.PublicKey))
	if err := Verify(canonical, sig, otherPub); err == nil {
		t.Fatal("signature verified with the wrong key")
	}
}

func TestHashHex(t *testing.T) {
	// SHA-256 of the empty string.
	if got := HashHex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty hash = %s", got)
	}
}
