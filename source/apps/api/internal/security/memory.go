package security

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryRepository is the in-process adapter used by ALLOW_MEMORY_DB and by
// tests. It is safe for concurrent use and never returns internal pointers.
type MemoryRepository struct {
	mu          sync.RWMutex
	tokens      map[string]*APIToken // by id
	byPrefix    map[string]string    // prefix -> id
	audit       []*AuditEvent
	proofs      map[string]*Proof // by execution id
	reputations map[string]*Reputation
}

func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{
		tokens:      map[string]*APIToken{},
		byPrefix:    map[string]string{},
		proofs:      map[string]*Proof{},
		reputations: map[string]*Reputation{},
	}
}

func cloneToken(t *APIToken) *APIToken {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneAudit(e *AuditEvent) *AuditEvent {
	if e == nil {
		return nil
	}
	c := *e
	return &c
}

func cloneProof(p *Proof) *Proof {
	if p == nil {
		return nil
	}
	c := *p
	if p.statement != nil {
		c.statement = append([]byte(nil), p.statement...)
	}
	return &c
}

func cloneReputation(r *Reputation) *Reputation {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

func (r *MemoryRepository) CreateToken(_ context.Context, token *APIToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	token.ID = uuid.NewString()
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	r.tokens[token.ID] = cloneToken(token)
	r.byPrefix[token.Prefix] = token.ID
	return nil
}

func (r *MemoryRepository) ListTokens(_ context.Context, userID string) ([]*APIToken, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*APIToken, 0, len(r.tokens))
	for _, t := range r.tokens {
		if t.UserID == userID {
			out = append(out, cloneToken(t))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (r *MemoryRepository) FindByPrefix(_ context.Context, prefix string) (*APIToken, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byPrefix[prefix]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneToken(r.tokens[id]), nil
}

func (r *MemoryRepository) RevokeToken(_ context.Context, userID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tokens[id]
	if !ok || t.UserID != userID {
		return ErrNotFound
	}
	now := time.Now().UTC()
	t.RevokedAt = &now
	return nil
}

func (r *MemoryRepository) TouchToken(_ context.Context, id string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tokens[id]
	if !ok {
		return ErrNotFound
	}
	used := at.UTC()
	t.LastUsed = &used
	return nil
}

func (r *MemoryRepository) AppendAudit(_ context.Context, event *AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	event.ID = uuid.NewString()
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	r.audit = append(r.audit, cloneAudit(event))
	return nil
}

func (r *MemoryRepository) ListAudit(_ context.Context, userID string, limit int) ([]*AuditEvent, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*AuditEvent, 0, len(r.audit))
	for _, e := range r.audit {
		if e.UserID == userID {
			out = append(out, cloneAudit(e))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *MemoryRepository) SaveProof(_ context.Context, proof *Proof) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if proof.SignedAt.IsZero() {
		proof.SignedAt = time.Now().UTC()
	}
	r.proofs[proof.ExecutionID] = cloneProof(proof)
	return nil
}

func (r *MemoryRepository) ProofByID(_ context.Context, id string) (*Proof, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.proofs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneProof(p), nil
}

func (r *MemoryRepository) RecentProofs(_ context.Context, limit int) ([]*Proof, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Proof, 0, len(r.proofs))
	for _, p := range r.proofs {
		out = append(out, cloneProof(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SignedAt.After(out[j].SignedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *MemoryRepository) UpdateReputation(_ context.Context, rep *Reputation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep.UpdatedAt = time.Now().UTC()
	r.reputations[rep.ProviderID] = cloneReputation(rep)
	return nil
}

func (r *MemoryRepository) ReputationByID(_ context.Context, providerID string) (*Reputation, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rep, ok := r.reputations[providerID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneReputation(rep), nil
}

func (r *MemoryRepository) TopProviders(_ context.Context, limit int) ([]*Reputation, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Reputation, 0, len(r.reputations))
	for _, rep := range r.reputations {
		out = append(out, cloneReputation(rep))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Successes == out[j].Successes {
			return out[i].AvgMs < out[j].AvgMs
		}
		return out[i].Successes > out[j].Successes
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
