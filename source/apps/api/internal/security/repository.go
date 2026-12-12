package security

import (
	"context"
	"time"
)

// Repository is the persistence port for the security context. Both the
// Postgres and in-memory adapters implement the same contract; the service
// never depends on either implementation.
type Repository interface {
	CreateToken(ctx context.Context, token *APIToken) error
	ListTokens(ctx context.Context, userID string) ([]*APIToken, error)
	FindByPrefix(ctx context.Context, prefix string) (*APIToken, error)
	RevokeToken(ctx context.Context, userID, id string) error
	TouchToken(ctx context.Context, id string, at time.Time) error

	AppendAudit(ctx context.Context, event *AuditEvent) error
	ListAudit(ctx context.Context, userID string, limit int) ([]*AuditEvent, error)

	SaveProof(ctx context.Context, proof *Proof) error
	ProofByID(ctx context.Context, id string) (*Proof, error)
	RecentProofs(ctx context.Context, limit int) ([]*Proof, error)

	UpdateReputation(ctx context.Context, rep *Reputation) error
	ReputationByID(ctx context.Context, providerID string) (*Reputation, error)
	TopProviders(ctx context.Context, limit int) ([]*Reputation, error)
}
