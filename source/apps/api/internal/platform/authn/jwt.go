package authn

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/roarexclamation/kuvio/apps/api/internal/platform/httpx"
)

// Manager issues and verifies access/refresh JWTs (stateless; logout is
// therefore client-side token disposal plus server-side no-op acknowledgement).
type Manager struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

type Claims struct {
	jwt.RegisteredClaims
	Email     string `json:"email"`
	Role      string `json:"role"`
	TokenType string `json:"token_type"`
}

const (
	AccessToken  = "access"
	RefreshToken = "refresh"
)

func NewManager(secret string, accessTTL, refreshTTL time.Duration) *Manager {
	return &Manager{secret: []byte(secret), accessTTL: accessTTL, refreshTTL: refreshTTL}
}

func (m *Manager) Issue(userID, email, role string) (access, refresh string, expiresIn int, err error) {
	now := time.Now()
	access, err = m.sign(userID, email, role, AccessToken, now.Add(m.accessTTL))
	if err != nil {
		return "", "", 0, err
	}
	refresh, err = m.sign(userID, email, role, RefreshToken, now.Add(m.refreshTTL))
	if err != nil {
		return "", "", 0, err
	}
	return access, refresh, int(m.accessTTL.Seconds()), nil
}

func (m *Manager) sign(userID, email, role, tokenType string, exp time.Time) (string, error) {
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(exp),
			Issuer:    "kuvio-api",
		},
		Email: email, Role: role, TokenType: tokenType,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(m.secret)
}

func (m *Manager) Parse(token string, wantType string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return m.secret, nil
	})
	if err != nil || !parsed.Valid {
		return nil, httpx.Unauthorized("Invalid or expired token")
	}
	if claims.TokenType != wantType {
		return nil, httpx.Unauthorized("Wrong token type")
	}
	return claims, nil
}

type ctxKey string

const claimsKey ctxKey = "claims"

func WithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsKey, c)
}

func ClaimsFrom(ctx context.Context) *Claims {
	if c, ok := ctx.Value(claimsKey).(*Claims); ok {
		return c
	}
	return nil
}

func UserID(ctx context.Context) string {
	if c := ClaimsFrom(ctx); c != nil {
		return c.Subject
	}
	return ""
}

// Middleware requires a valid access token. Roles, when given, restricts access.
func (m *Manager) Middleware(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Another middleware (e.g. scoped API tokens) may already have
			// authenticated the subject and populated claims.
			if ClaimsFrom(r.Context()) != nil {
				next.ServeHTTP(w, r)
				return
			}
			h := r.Header.Get("Authorization")
			if !strings.HasPrefix(h, "Bearer ") {
				httpx.WriteError(w, httpx.Unauthorized("Authorization header required"))
				return
			}
			claims, err := m.Parse(strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")), AccessToken)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if len(roles) > 0 {
				ok := false
				for _, role := range roles {
					if claims.Role == role {
						ok = true
					}
				}
				if !ok {
					httpx.WriteError(w, httpx.Forbidden("Insufficient role"))
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		})
	}
}
