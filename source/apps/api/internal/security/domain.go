// Package security implements the platform's API tokens, audit trail and
// signed execution proofs. It is a bounded context in the same style as the
// identity/billing/functions packages: domain types, a persistence port, two
// adapters (Postgres and memory) and a service with HTTP handlers.
package security

import (
	"errors"
	"time"
)

var (
	// ErrNotFound is returned when a token, proof or reputation is missing.
	ErrNotFound = errors.New("security: not found")
	// ErrInvalidToken means a presented API token is malformed or unknown.
	ErrInvalidToken = errors.New("security: invalid API token")
	// ErrTokenRevoked means the API token has been revoked by its owner.
	ErrTokenRevoked = errors.New("security: API token revoked")
	// ErrInvalidScope means a requested scope is not in the allowlist.
	ErrInvalidScope = errors.New("security: invalid scope")
	// ErrInvalidSignature means a proof statement or signature did not verify.
	ErrInvalidSignature = errors.New("security: invalid proof signature")
)

// APIToken is a scoped, revocable credential for programmatic API access.
// Only the hash of the plaintext is persisted; Prefix supports fast lookup.
type APIToken struct {
	ID        string
	UserID    string
	Name      string
	Prefix    string
	TokenHash string
	Scopes    string // comma-separated, canonical order
	LastUsed  *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// AuditEvent is one security-relevant action. UserID may be empty for
// system-generated events.
type AuditEvent struct {
	ID        string
	UserID    string
	Action    string
	Resource  string
	Detail    string
	IP        string
	CreatedAt time.Time
}

// Proof is a provider-signed statement about one execution. Hashes stored in
// the database are lowercase hex; Signature and PublicKey are base64 text.
type Proof struct {
	ExecutionID string
	FunctionID  string
	ProviderID  string
	Signature   string
	PublicKey   string
	InputHash   string
	OutputHash  string
	Status      string
	DurationMs  int
	SignedAt    time.Time

	// statement is the exact bytes that were signed; it is populated by the
	// adapters so Proof can be re-verified without re-encoding differences.
	statement []byte
}

// Statement returns the exact signed bytes (may be empty for legacy rows).
func (p *Proof) Statement() []byte { return append([]byte(nil), p.statement...) }

// Reputation is the rollup used to rank provider nodes.
type Reputation struct {
	ProviderID string
	Executions int
	Successes  int
	AvgMs      float64
	Region     string
	UpdatedAt  time.Time
}
