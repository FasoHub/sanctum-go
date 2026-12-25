package sanctum

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SQLDialect identifies the SQL placeholder and DDL dialect used by SQLStore.
type SQLDialect string

const (
	DialectPostgres SQLDialect = "postgres"
	DialectMySQL    SQLDialect = "mysql"
	DialectSQLite   SQLDialect = "sqlite"
)

// SQLStore persists personal access tokens in a relational database using
// strictly parameterized database/sql queries.
type SQLStore struct {
	db      *sql.DB
	dialect SQLDialect
	table   string
}

// SQLStoreOption configures a SQLStore instance.
type SQLStoreOption func(*SQLStore)

// WithTableName overrides the default "personal_access_tokens" table name.
// Only ASCII letters, digits, and underscores are accepted to prevent SQL injection.
func WithTableName(name string) SQLStoreOption {
	return func(s *SQLStore) {
		if isSafeIdentifier(name) {
			s.table = name
		}
	}
}

// NewSQLStore builds a SQLStore backed by db using the specified dialect.
func NewSQLStore(db *sql.DB, dialect SQLDialect, opts ...SQLStoreOption) (*SQLStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB must not be nil", ErrInvalidInput)
	}
	switch dialect {
	case DialectPostgres, DialectMySQL, DialectSQLite:
	default:
		return nil, fmt.Errorf("%w: unsupported SQL dialect %q", ErrInvalidInput, dialect)
	}

	store := &SQLStore{
		db:      db,
		dialect: dialect,
		table:   "personal_access_tokens",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(store)
		}
	}
	return store, nil
}

func isSafeIdentifier(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func (s *SQLStore) ph(index int) string {
	if s.dialect == DialectPostgres {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

// Create inserts a new personal access token row using parameterized bindings.
func (s *SQLStore) Create(ctx context.Context, token *PersonalAccessToken) (*PersonalAccessToken, error) {
	if token == nil {
		return nil, ErrInvalidInput
	}

	abilitiesJSON, err := encodeAbilities(token.Abilities)
	if err != nil {
		return nil, fmt.Errorf("sanctum: encode abilities: %w", err)
	}

	cp := token.Clone()
	if s.dialect == DialectPostgres {
		query := fmt.Sprintf(
			`INSERT INTO %s (tokenable_type, tokenable_id, name, token, abilities, last_used_at, expires_at, created_at, updated_at)
			 VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
			 RETURNING id`,
			s.table,
			s.ph(1), s.ph(2), s.ph(3), s.ph(4), s.ph(5), s.ph(6), s.ph(7), s.ph(8), s.ph(9),
		)
		err = s.db.QueryRowContext(
			ctx, query,
			cp.TokenableType, cp.TokenableID, cp.Name, cp.TokenHash, abilitiesJSON,
			cp.LastUsedAt, cp.ExpiresAt, cp.CreatedAt, cp.UpdatedAt,
		).Scan(&cp.ID)
		if err != nil {
			return nil, fmt.Errorf("sanctum: insert token: %w", err)
		}
		return cp, nil
	}

	query := fmt.Sprintf(
		`INSERT INTO %s (tokenable_type, tokenable_id, name, token, abilities, last_used_at, expires_at, created_at, updated_at)
		 VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)`,
		s.table,
		s.ph(1), s.ph(2), s.ph(3), s.ph(4), s.ph(5), s.ph(6), s.ph(7), s.ph(8), s.ph(9),
	)
	res, err := s.db.ExecContext(
		ctx, query,
		cp.TokenableType, cp.TokenableID, cp.Name, cp.TokenHash, abilitiesJSON,
		cp.LastUsedAt, cp.ExpiresAt, cp.CreatedAt, cp.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("sanctum: insert token: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("sanctum: read last insert id: %w", err)
	}
	cp.ID = id
	return cp, nil
}

// FindByID fetches a token by its primary key (PRIMARY KEY index scan).
func (s *SQLStore) FindByID(ctx context.Context, id int64) (*PersonalAccessToken, error) {
	query := fmt.Sprintf(
		`SELECT id, tokenable_type, tokenable_id, name, token, abilities, last_used_at, expires_at, created_at, updated_at
		 FROM %s WHERE id = %s`,
		s.table, s.ph(1),
	)
	return s.scanToken(s.db.QueryRowContext(ctx, query, id))
}

// FindByHash fetches a token by its SHA-256 hex digest (idx_pat_token_unique index scan).
func (s *SQLStore) FindByHash(ctx context.Context, tokenHash string) (*PersonalAccessToken, error) {
	query := fmt.Sprintf(
		`SELECT id, tokenable_type, tokenable_id, name, token, abilities, last_used_at, expires_at, created_at, updated_at
		 FROM %s WHERE token = %s`,
		s.table, s.ph(1),
	)
	return s.scanToken(s.db.QueryRowContext(ctx, query, tokenHash))
}

// ListByTokenable returns paginated tokens for a tokenable (idx_pat_tokenable index scan).
func (s *SQLStore) ListByTokenable(ctx context.Context, tokenable Tokenable, opts ListOptions) ([]PersonalAccessToken, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}

	query := fmt.Sprintf(
		`SELECT id, tokenable_type, tokenable_id, name, token, abilities, last_used_at, expires_at, created_at, updated_at
		 FROM %s WHERE tokenable_type = %s AND tokenable_id = %s
		 ORDER BY id DESC LIMIT %s OFFSET %s`,
		s.table, s.ph(1), s.ph(2), s.ph(3), s.ph(4),
	)
	rows, err := s.db.QueryContext(ctx, query, tokenable.Type, tokenable.ID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("sanctum: list tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make([]PersonalAccessToken, 0)
	for rows.Next() {
		tok, err := scanTokenRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sanctum: iterate tokens: %w", err)
	}
	return result, nil
}

// TouchLastUsed conditionally updates last_used_at only if null or older than minThreshold.
func (s *SQLStore) TouchLastUsed(ctx context.Context, id int64, usedAt time.Time, minThreshold time.Time) error {
	query := fmt.Sprintf(
		`UPDATE %s SET last_used_at = %s, updated_at = %s
		 WHERE id = %s AND (last_used_at IS NULL OR last_used_at < %s)`,
		s.table, s.ph(1), s.ph(2), s.ph(3), s.ph(4),
	)
	u := usedAt.UTC()
	if _, err := s.db.ExecContext(ctx, query, u, u, id, minThreshold.UTC()); err != nil {
		return fmt.Errorf("sanctum: touch last_used_at: %w", err)
	}
	return nil
}

// DeleteByID revokes a single token by ID.
func (s *SQLStore) DeleteByID(ctx context.Context, id int64) error {
	query := fmt.Sprintf(`DELETE FROM %s WHERE id = %s`, s.table, s.ph(1))
	res, err := s.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("sanctum: delete token %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sanctum: delete token rows affected: %w", err)
	}
	if affected == 0 {
		return ErrTokenNotFound
	}
	return nil
}

// DeleteAllByTokenable revokes all tokens owned by tokenable.
func (s *SQLStore) DeleteAllByTokenable(ctx context.Context, tokenable Tokenable) (int64, error) {
	query := fmt.Sprintf(
		`DELETE FROM %s WHERE tokenable_type = %s AND tokenable_id = %s`,
		s.table, s.ph(1), s.ph(2),
	)
	res, err := s.db.ExecContext(ctx, query, tokenable.Type, tokenable.ID)
	if err != nil {
		return 0, fmt.Errorf("sanctum: delete tokens for %s/%s: %w", tokenable.Type, tokenable.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sanctum: delete all rows affected: %w", err)
	}
	return affected, nil
}

// PruneExpired deletes expired tokens older than before, batched when batchSize > 0
// to avoid long-running table locks in production.
func (s *SQLStore) PruneExpired(ctx context.Context, before time.Time, batchSize int) (int64, error) {
	var (
		query string
		args  []any
	)
	cutoff := before.UTC()
	if batchSize > 0 {
		switch s.dialect {
		case DialectMySQL:
			query = fmt.Sprintf(
				`DELETE FROM %s WHERE expires_at IS NOT NULL AND expires_at <= %s LIMIT %s`,
				s.table, s.ph(1), s.ph(2),
			)
			args = []any{cutoff, batchSize}
		default:
			// Works cleanly on both PostgreSQL (uses idx_pat_expires_at) and SQLite.
			query = fmt.Sprintf(
				`DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE expires_at IS NOT NULL AND expires_at <= %s LIMIT %s)`,
				s.table, s.table, s.ph(1), s.ph(2),
			)
			args = []any{cutoff, batchSize}
		}
	} else {
		query = fmt.Sprintf(
			`DELETE FROM %s WHERE expires_at IS NOT NULL AND expires_at <= %s`,
			s.table, s.ph(1),
		)
		args = []any{cutoff}
	}

	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("sanctum: prune expired tokens: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sanctum: prune rows affected: %w", err)
	}
	return affected, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *SQLStore) scanToken(row rowScanner) (*PersonalAccessToken, error) {
	tok, err := scanTokenRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTokenNotFound
	}
	return tok, err
}

func scanTokenRow(row rowScanner) (*PersonalAccessToken, error) {
	var (
		tok          PersonalAccessToken
		abilitiesRaw sql.NullString
		lastUsedAt   sql.NullTime
		expiresAt    sql.NullTime
	)
	err := row.Scan(
		&tok.ID,
		&tok.TokenableType,
		&tok.TokenableID,
		&tok.Name,
		&tok.TokenHash,
		&abilitiesRaw,
		&lastUsedAt,
		&expiresAt,
		&tok.CreatedAt,
		&tok.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	if abilitiesRaw.Valid && strings.TrimSpace(abilitiesRaw.String) != "" {
		abilities, err := decodeAbilities(abilitiesRaw.String)
		if err != nil {
			return nil, fmt.Errorf("sanctum: decode abilities for token %d: %w", tok.ID, err)
		}
		tok.Abilities = abilities
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time.UTC()
		tok.LastUsedAt = &t
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		tok.ExpiresAt = &t
	}
	tok.CreatedAt = tok.CreatedAt.UTC()
	tok.UpdatedAt = tok.UpdatedAt.UTC()
	return &tok, nil
}

func encodeAbilities(abilities []string) (sql.NullString, error) {
	if abilities == nil {
		return sql.NullString{Valid: false}, nil
	}
	b, err := json.Marshal(abilities)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func decodeAbilities(raw string) ([]string, error) {
	var abilities []string
	if err := json.Unmarshal([]byte(raw), &abilities); err != nil {
		return nil, err
	}
	return abilities, nil
}
