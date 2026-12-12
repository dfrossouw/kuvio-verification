package security

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/roarexclamation/kuvio/apps/api/internal/platform/store"
)

// PostgresRepository persists the security context in the platform database.
type PostgresRepository struct {
	db *store.Pool

	// The platform migration predates the richer proof statement. The extra
	// fields are added idempotently so a signed proof can be republished with
	// its public key and canonical bytes, without editing the migration.
	schemaMu sync.Mutex
	schemaOK bool
}

func NewPostgresRepository(db *store.Pool) *PostgresRepository { return &PostgresRepository{db: db} }

const tokenCols = `id::text, user_id::text, name, prefix, token_hash, scopes, last_used, revoked_at, created_at`
const auditCols = `id::text, COALESCE(user_id::text,''), action, resource, detail, ip, created_at`
const reputationCols = `provider_id::text, executions, successes, avg_ms, region, updated_at`

const proofCols = `execution_id::text, signature, input_hash, output_hash,
	COALESCE(function_id,''), COALESCE(provider_id,''), COALESCE(public_key,''),
	COALESCE(status,''), duration_ms, COALESCE(statement,''), signed_at`

var proofColumns = []string{
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS function_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS provider_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS public_key TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS duration_ms INT NOT NULL DEFAULT 0`,
	`ALTER TABLE execution_proofs ADD COLUMN IF NOT EXISTS statement TEXT NOT NULL DEFAULT ''`,
}

func (r *PostgresRepository) ensureProofColumns(ctx context.Context) error {
	r.schemaMu.Lock()
	defer r.schemaMu.Unlock()
	if r.schemaOK {
		return nil
	}
	for _, ddl := range proofColumns {
		if _, err := r.db.Exec(ctx, ddl); err != nil {
			return err
		}
	}
	r.schemaOK = true
	return nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanToken(row pgx.Row) (*APIToken, error) {
	t := &APIToken{}
	if err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.TokenHash, &t.Scopes,
		&t.LastUsed, &t.RevokedAt, &t.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return t, nil
}

func scanAudit(row pgx.Row) (*AuditEvent, error) {
	e := &AuditEvent{}
	if err := row.Scan(&e.ID, &e.UserID, &e.Action, &e.Resource, &e.Detail, &e.IP, &e.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return e, nil
}

func scanProof(row pgx.Row) (*Proof, error) {
	p := &Proof{}
	var statement string
	if err := row.Scan(&p.ExecutionID, &p.Signature, &p.InputHash, &p.OutputHash,
		&p.FunctionID, &p.ProviderID, &p.PublicKey, &p.Status, &p.DurationMs,
		&statement, &p.SignedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if statement != "" {
		p.statement = []byte(statement)
	}
	return p, nil
}

func scanReputation(row pgx.Row) (*Reputation, error) {
	rep := &Reputation{}
	if err := row.Scan(&rep.ProviderID, &rep.Executions, &rep.Successes, &rep.AvgMs, &rep.Region, &rep.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return rep, nil
}

func (r *PostgresRepository) CreateToken(ctx context.Context, token *APIToken) error {
	return r.db.QueryRow(ctx, `INSERT INTO api_tokens(user_id,name,prefix,token_hash,scopes)
		VALUES($1,$2,$3,$4,$5) RETURNING `+tokenCols,
		token.UserID, token.Name, token.Prefix, token.TokenHash, token.Scopes).
		Scan(&token.ID, &token.UserID, &token.Name, &token.Prefix, &token.TokenHash,
			&token.Scopes, &token.LastUsed, &token.RevokedAt, &token.CreatedAt)
}

func (r *PostgresRepository) ListTokens(ctx context.Context, userID string) ([]*APIToken, error) {
	rows, err := r.db.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) FindByPrefix(ctx context.Context, prefix string) (*APIToken, error) {
	return scanToken(r.db.QueryRow(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE prefix=$1`, prefix))
}

func (r *PostgresRepository) RevokeToken(ctx context.Context, userID, id string) error {
	tag, err := r.db.Exec(ctx, `UPDATE api_tokens SET revoked_at=now()
		WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) TouchToken(ctx context.Context, id string, at time.Time) error {
	_, err := r.db.Exec(ctx, `UPDATE api_tokens SET last_used=$2 WHERE id=$1`, id, at)
	return err
}

func (r *PostgresRepository) AppendAudit(ctx context.Context, event *AuditEvent) error {
	return r.db.QueryRow(ctx, `INSERT INTO audit_logs(user_id,action,resource,detail,ip)
		VALUES($1,$2,$3,$4,$5) RETURNING `+auditCols,
		nullIfEmpty(event.UserID), event.Action, event.Resource, event.Detail, event.IP).
		Scan(&event.ID, &event.UserID, &event.Action, &event.Resource,
			&event.Detail, &event.IP, &event.CreatedAt)
}

func (r *PostgresRepository) ListAudit(ctx context.Context, userID string, limit int) ([]*AuditEvent, error) {
	rows, err := r.db.Query(ctx, `SELECT `+auditCols+` FROM audit_logs WHERE user_id=$1
		ORDER BY created_at DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) SaveProof(ctx context.Context, proof *Proof) error {
	if err := r.ensureProofColumns(ctx); err != nil {
		return err
	}
	_, err := r.db.Exec(ctx, `INSERT INTO execution_proofs
		(execution_id,signature,input_hash,output_hash,function_id,provider_id,public_key,status,duration_ms,statement,signed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (execution_id) DO UPDATE SET
			signature=EXCLUDED.signature, input_hash=EXCLUDED.input_hash, output_hash=EXCLUDED.output_hash,
			function_id=EXCLUDED.function_id, provider_id=EXCLUDED.provider_id,
			public_key=EXCLUDED.public_key, status=EXCLUDED.status,
			duration_ms=EXCLUDED.duration_ms, statement=EXCLUDED.statement, signed_at=EXCLUDED.signed_at`,
		proof.ExecutionID, proof.Signature, proof.InputHash, proof.OutputHash,
		proof.FunctionID, proof.ProviderID, proof.PublicKey, proof.Status, proof.DurationMs,
		string(proof.statement), proof.SignedAt)
	return err
}

func (r *PostgresRepository) ProofByID(ctx context.Context, id string) (*Proof, error) {
	if err := r.ensureProofColumns(ctx); err != nil {
		return nil, err
	}
	return scanProof(r.db.QueryRow(ctx, `SELECT `+proofCols+` FROM execution_proofs WHERE execution_id=$1`, id))
}

func (r *PostgresRepository) RecentProofs(ctx context.Context, limit int) ([]*Proof, error) {
	if err := r.ensureProofColumns(ctx); err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, `SELECT `+proofCols+` FROM execution_proofs
		ORDER BY signed_at DESC, execution_id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Proof
	for rows.Next() {
		p, err := scanProof(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) UpdateReputation(ctx context.Context, rep *Reputation) error {
	return r.db.QueryRow(ctx, `INSERT INTO provider_reputation(provider_id,executions,successes,avg_ms,region)
		VALUES($1,$2,$3,$4,$5)
		ON CONFLICT (provider_id) DO UPDATE SET executions=EXCLUDED.executions,
			successes=EXCLUDED.successes, avg_ms=EXCLUDED.avg_ms, region=EXCLUDED.region,
			updated_at=now() RETURNING `+reputationCols,
		rep.ProviderID, rep.Executions, rep.Successes, rep.AvgMs, rep.Region).
		Scan(&rep.ProviderID, &rep.Executions, &rep.Successes, &rep.AvgMs, &rep.Region, &rep.UpdatedAt)
}

func (r *PostgresRepository) ReputationByID(ctx context.Context, providerID string) (*Reputation, error) {
	return scanReputation(r.db.QueryRow(ctx, `SELECT `+reputationCols+` FROM provider_reputation WHERE provider_id=$1`, providerID))
}

func (r *PostgresRepository) TopProviders(ctx context.Context, limit int) ([]*Reputation, error) {
	rows, err := r.db.Query(ctx, `SELECT `+reputationCols+` FROM provider_reputation
		ORDER BY successes DESC, avg_ms ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Reputation
	for rows.Next() {
		rep, err := scanReputation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}
