package security

import "context"

const (
	defaultAuditLimit = 50
	maxAuditLimit     = 500
)

// Record appends a security-relevant event to the audit trail.
func (s *Service) Record(ctx context.Context, userID, action, resource, detail, ip string) error {
	return s.repo.AppendAudit(ctx, &AuditEvent{
		UserID: userID, Action: action, Resource: resource, Detail: detail, IP: ip,
	})
}

// AuditLog returns the caller's most recent audit events, newest first.
func (s *Service) AuditLog(ctx context.Context, userID string, limit int) ([]*AuditEvent, error) {
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}
	out, err := s.repo.ListAudit(ctx, userID, limit)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []*AuditEvent{}
	}
	return out, nil
}
