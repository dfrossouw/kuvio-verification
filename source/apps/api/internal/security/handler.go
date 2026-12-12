package security

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/roarexclamation/kuvio/apps/api/internal/platform/authn"
	"github.com/roarexclamation/kuvio/apps/api/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// RegisterRoutes mounts the security endpoints on a versioned API router.
// Authenticated routes use the supplied middleware (typically the JWT
// middleware wrapped by the service's APITokenMiddleware).
func (h *Handler) RegisterRoutes(r chi.Router, authMW func(http.Handler) http.Handler) {
	guard := authMW
	if guard == nil {
		guard = func(next http.Handler) http.Handler { return next }
	}
	r.With(guard).Group(func(r chi.Router) {
		r.Get("/tokens", h.listTokens)
		r.Post("/tokens", h.createToken)
		r.Delete("/tokens/{id}", h.revokeToken)
		r.Get("/audit", h.audit)
		r.Get("/reputation", h.reputation)
		r.Get("/reputation/top", h.topProviders)
	})
	r.Get("/proofs/{id}", h.proof)
	r.Get("/proofs/log", h.transparencyLog)
}

// RegisterRoutes is a convenience wrapper for wiring the security service
// without constructing a Handler explicitly.
func RegisterRoutes(r chi.Router, authMW func(http.Handler) http.Handler, svc *Service) {
	NewHandler(svc).RegisterRoutes(r, authMW)
}

type tokenResponse struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Scopes    []string   `json:"scopes"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	Token     string     `json:"token,omitempty"` // plaintext, returned only on creation
}

func toTokenResponse(t *APIToken) tokenResponse {
	return tokenResponse{
		ID: t.ID, Name: t.Name, Prefix: t.Prefix, Scopes: parseScopes(t.Scopes),
		LastUsed: t.LastUsed, RevokedAt: t.RevokedAt, CreatedAt: t.CreatedAt,
	}
}

type auditResponse struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	IP        string    `json:"ip,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func toAuditResponse(e *AuditEvent) auditResponse {
	return auditResponse{
		ID: e.ID, UserID: e.UserID, Action: e.Action, Resource: e.Resource,
		Detail: e.Detail, IP: e.IP, CreatedAt: e.CreatedAt,
	}
}

type proofResponse struct {
	ExecutionID string    `json:"execution_id"`
	FunctionID  string    `json:"function_id,omitempty"`
	ProviderID  string    `json:"provider_id,omitempty"`
	Signature   string    `json:"signature"`
	PublicKey   string    `json:"public_key,omitempty"`
	InputHash   string    `json:"input_hash"`
	OutputHash  string    `json:"output_hash"`
	Status      string    `json:"status,omitempty"`
	DurationMs  int       `json:"duration_ms"`
	SignedAt    time.Time `json:"signed_at"`
	Verified    bool      `json:"verified"`
	Statement   string    `json:"statement,omitempty"`
}

func toProofResponse(p *Proof, verified bool) proofResponse {
	return proofResponse{
		ExecutionID: p.ExecutionID, FunctionID: p.FunctionID, ProviderID: p.ProviderID,
		Signature: p.Signature, PublicKey: p.PublicKey, InputHash: p.InputHash,
		OutputHash: p.OutputHash, Status: p.Status, DurationMs: p.DurationMs,
		SignedAt: p.SignedAt, Verified: verified, Statement: string(p.Statement()),
	}
}

type reputationResponse struct {
	ProviderID string    `json:"provider_id"`
	Executions int       `json:"executions"`
	Successes  int       `json:"successes"`
	AvgMs      float64   `json:"avg_ms"`
	Region     string    `json:"region,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func toReputationResponse(r *Reputation) reputationResponse {
	return reputationResponse{
		ProviderID: r.ProviderID, Executions: r.Executions, Successes: r.Successes,
		AvgMs: r.AvgMs, Region: r.Region, UpdatedAt: r.UpdatedAt,
	}
}

func requestIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if real := r.Header.Get("X-Real-Ip"); real != "" {
		return strings.TrimSpace(real)
	}
	host, _, found := strings.Cut(r.RemoteAddr, ":")
	if found {
		return host
	}
	return r.RemoteAddr
}

func queryLimit(r *http.Request, fallback int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func (h *Handler) listTokens(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.List(r.Context(), authn.UserID(r.Context()))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]tokenResponse, 0, len(list))
	for _, t := range list {
		out = append(out, toTokenResponse(t))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Scopes string `json:"scopes"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.WriteError(w, err)
		return
	}
	userID := authn.UserID(r.Context())
	plaintext, token, err := h.svc.IssueToken(r.Context(), userID, req.Name, req.Scopes)
	if err != nil {
		if errors.Is(err, ErrInvalidScope) {
			httpx.WriteError(w, httpx.BadRequest(err.Error()))
			return
		}
		httpx.WriteError(w, err)
		return
	}
	if err := h.svc.Record(r.Context(), userID, "token.issue", "api_tokens/"+token.ID,
		"issued scopes="+token.Scopes, requestIP(r)); err != nil {
		httpx.WriteError(w, err)
		return
	}
	resp := toTokenResponse(token)
	resp.Token = plaintext
	httpx.WriteJSON(w, http.StatusCreated, resp)
}

func (h *Handler) revokeToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	userID := authn.UserID(r.Context())
	if err := h.svc.Revoke(r.Context(), userID, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			httpx.WriteError(w, httpx.NotFound("API token not found"))
			return
		}
		httpx.WriteError(w, err)
		return
	}
	if err := h.svc.Record(r.Context(), userID, "token.revoke", "api_tokens/"+id, "", requestIP(r)); err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "revoked"})
}

func (h *Handler) audit(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.AuditLog(r.Context(), authn.UserID(r.Context()), queryLimit(r, defaultAuditLimit))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]auditResponse, 0, len(list))
	for _, e := range list {
		out = append(out, toAuditResponse(e))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) reputation(w http.ResponseWriter, r *http.Request) {
	providerID := authn.UserID(r.Context())
	rep, err := h.svc.Reputation(r.Context(), providerID)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			httpx.WriteError(w, err)
			return
		}
		rep = &Reputation{ProviderID: providerID}
	}
	httpx.WriteJSON(w, http.StatusOK, toReputationResponse(rep))
}

func (h *Handler) topProviders(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.TopProviders(r.Context(), queryLimit(r, 20))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]reputationResponse, 0, len(list))
	for _, rep := range list {
		out = append(out, toReputationResponse(rep))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) proof(w http.ResponseWriter, r *http.Request) {
	p, verified, err := h.svc.Proof(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			httpx.WriteError(w, httpx.NotFound("Proof not found"))
			return
		}
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toProofResponse(p, verified))
}

func (h *Handler) transparencyLog(w http.ResponseWriter, r *http.Request) {
	root, count, err := h.svc.TransparencyRoot(r.Context())
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"root": root, "count": count})
}
