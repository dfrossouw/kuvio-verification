package security

import (
	"context"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/roarexclamation/kuvio/apps/api/internal/platform/authn"
	"github.com/roarexclamation/kuvio/apps/api/internal/platform/httpx"
)

// Private typed context keys prevent collisions with other packages' values.
type contextKey struct{}

var (
	scopesKey   contextKey
	apiTokenKey contextKey
)

// WithScopes attaches the scopes of an authenticated API token to ctx.
func WithScopes(ctx context.Context, scopes []string) context.Context {
	return context.WithValue(ctx, scopesKey, append([]string(nil), scopes...))
}

// ScopesFrom returns the API-token scopes in ctx, or nil when the request was
// authenticated by a session JWT instead.
func ScopesFrom(ctx context.Context) []string {
	if scopes, ok := ctx.Value(scopesKey).([]string); ok {
		return append([]string(nil), scopes...)
	}
	return nil
}

func WithToken(ctx context.Context, token *APIToken) context.Context {
	return context.WithValue(ctx, apiTokenKey, token)
}

// TokenFrom returns the API token used to authenticate the request, if any.
func TokenFrom(ctx context.Context) *APIToken {
	if token, ok := ctx.Value(apiTokenKey).(*APIToken); ok {
		return token
	}
	return nil
}

func parseScopes(csv string) []string {
	out := make([]string, 0)
	for _, raw := range strings.Split(csv, ",") {
		if scope := strings.TrimSpace(raw); scope != "" {
			out = append(out, scope)
		}
	}
	return out
}

// APITokenMiddleware authenticates `kuvio_` credentials and exposes their
// scopes (and subject) to downstream handlers. Other Authorization schemes
// are left untouched for the JWT middleware to handle.
func (s *Service) APITokenMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(header, "Bearer ") {
			header = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		}
		if !strings.HasPrefix(header, tokenPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		token, err := s.AuthenticateToken(r.Context(), header)
		if err != nil {
			httpx.WriteError(w, httpx.Unauthorized("Invalid or revoked API token"))
			return
		}
		ctx := WithScopes(r.Context(), parseScopes(token.Scopes))
		ctx = WithToken(ctx, token)
		// Handlers use authn.UserID; give them the token owner as the subject.
		ctx = authn.WithClaims(ctx, &authn.Claims{
			RegisteredClaims: jwt.RegisteredClaims{Subject: token.UserID, Issuer: "kuvio-api"},
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireScope denies a request unless an API token carried the scope. JWT
// sessions are not scoped and therefore cannot satisfy this middleware.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, have := range ScopesFrom(r.Context()) {
				if have == scope {
					next.ServeHTTP(w, r)
					return
				}
			}
			httpx.WriteError(w, httpx.Forbidden("Missing required scope: "+scope))
		})
	}
}
