package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AllowedScopes is the complete set of scopes an API token may carry.
var AllowedScopes = []string{
	"functions:read",
	"functions:write",
	"provider:read",
	"billing:read",
	"admin:read",
}

const tokenPrefix = "kuvio_"
const tokenRandomBytes = 32

type Service struct {
	repo      Repository
	jwtSecret []byte // retained for JWT-bound checks when wired standalone
}

// NewService creates the security service. jwtSecret is the configured JWT
// signing secret; API tokens are random opaque strings and are never derived
// from it, but the service holds it so a single service can be wired into
// both session and programmatic authentication paths.
func NewService(repo Repository, jwtSecret []byte) *Service {
	secret := append([]byte(nil), jwtSecret...)
	return &Service{repo: repo, jwtSecret: secret}
}

var allowedScopeSet = func() map[string]bool {
	m := make(map[string]bool, len(AllowedScopes))
	for _, scope := range AllowedScopes {
		m[scope] = true
	}
	return m
}()

// normalizeScopes validates a comma-separated scope list and returns it in
// canonical (allowlist) order, without duplicates.
func normalizeScopes(scopes string) (string, error) {
	seen := map[string]bool{}
	for _, raw := range strings.Split(scopes, ",") {
		scope := strings.TrimSpace(raw)
		if scope == "" {
			continue
		}
		if !allowedScopeSet[scope] {
			return "", fmt.Errorf("%w: %s", ErrInvalidScope, scope)
		}
		seen[scope] = true
	}
	if len(seen) == 0 {
		return "", fmt.Errorf("%w: at least one scope is required", ErrInvalidScope)
	}
	out := make([]string, 0, len(seen))
	for _, scope := range AllowedScopes {
		if seen[scope] {
			out = append(out, scope)
		}
	}
	return strings.Join(out, ","), nil
}

func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// IssueToken creates a revocable API token. The returned plaintext is shown
// to the caller exactly once; only its prefix and SHA-256 hash are stored.
func (s *Service) IssueToken(ctx context.Context, userID, name, scopes string) (plaintext string, token *APIToken, err error) {
	if strings.TrimSpace(userID) == "" {
		return "", nil, fmt.Errorf("%w: user ID is required", ErrInvalidToken)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "API token"
	}
	canonical, err := normalizeScopes(scopes)
	if err != nil {
		return "", nil, err
	}
	raw := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	plaintext = tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	if len(plaintext) <= 16 {
		return "", nil, fmt.Errorf("generate API token: insufficient length")
	}
	token = &APIToken{
		UserID:    userID,
		Name:      name,
		Prefix:    plaintext[:16],
		TokenHash: hashToken(plaintext),
		Scopes:    canonical,
	}
	if err := s.repo.CreateToken(ctx, token); err != nil {
		return "", nil, err
	}
	return plaintext, token, nil
}

// AuthenticateToken looks up a presented token by prefix, verifies its hash
// in constant time, rejects revoked tokens and records last use.
func (s *Service) AuthenticateToken(ctx context.Context, plaintext string) (*APIToken, error) {
	if !strings.HasPrefix(plaintext, tokenPrefix) || len(plaintext) <= 16 {
		return nil, ErrInvalidToken
	}
	prefix := plaintext[:16]
	token, err := s.repo.FindByPrefix(ctx, prefix)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	want := hashToken(plaintext)
	if subtle.ConstantTimeCompare([]byte(token.TokenHash), []byte(want)) != 1 {
		return nil, ErrInvalidToken
	}
	if token.RevokedAt != nil {
		return nil, ErrTokenRevoked
	}
	now := time.Now().UTC()
	if err := s.repo.TouchToken(ctx, token.ID, now); err != nil {
		return nil, err
	}
	token.LastUsed = &now
	return token, nil
}

// List returns the caller's tokens, newest first.
func (s *Service) List(ctx context.Context, userID string) ([]*APIToken, error) {
	out, err := s.repo.ListTokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []*APIToken{}
	}
	return out, nil
}

// Revoke permanently disables a token owned by userID.
func (s *Service) Revoke(ctx context.Context, userID, id string) error {
	return s.repo.RevokeToken(ctx, userID, id)
}
