package sanctum

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMigrationsEmbedded(t *testing.T) {
	dialects := []SQLDialect{DialectPostgres, DialectMySQL, DialectSQLite}
	for _, d := range dialects {
		t.Run(string(d), func(t *testing.T) {
			up, err := MigrationUp(d)
			if err != nil {
				t.Fatalf("MigrationUp(%s) failed: %v", d, err)
			}
			if !strings.Contains(up, "personal_access_tokens") || !strings.Contains(up, "idx_pat_token_unique") {
				t.Fatalf("unexpected UP SQL for %s:\n%s", d, up)
			}

			down, err := MigrationDown(d)
			if err != nil {
				t.Fatalf("MigrationDown(%s) failed: %v", d, err)
			}
			if !strings.Contains(down, "DROP TABLE IF EXISTS personal_access_tokens") {
				t.Fatalf("unexpected DOWN SQL for %s:\n%s", d, down)
			}
		})
	}

	if _, err := MigrationUp("oracle"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported dialect, got %v", err)
	}
}

// Minimal in-process database/sql driver to verify SQLStore parameterized queries
// without pulling external CGo or third-party SQL drivers into go.mod.
type capturedCall struct {
	query string
	args  []driver.NamedValue
}

type stubDriverState struct {
	mu           sync.Mutex
	calls        []capturedCall
	rows         [][]driver.Value
	rowsAffected int64
	lastInsertID int64
}

type stubDriver struct{ state *stubDriverState }
type stubConn struct{ state *stubDriverState }
type stubResult struct {
	id       int64
	affected int64
}
type stubRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (d *stubDriver) Open(string) (driver.Conn, error) { return &stubConn{state: d.state}, nil }
func (c *stubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *stubConn) Close() error              { return nil }
func (c *stubConn) Begin() (driver.Tx, error) { return nil, errors.New("not implemented") }

func (c *stubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.calls = append(c.state.calls, capturedCall{query: query, args: args})
	return stubResult{id: c.state.lastInsertID, affected: c.state.rowsAffected}, nil
}

func (c *stubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	c.state.calls = append(c.state.calls, capturedCall{query: query, args: args})
	cols := []string{"id", "tokenable_type", "tokenable_id", "name", "token", "abilities", "last_used_at", "expires_at", "created_at", "updated_at"}
	if strings.Contains(query, "RETURNING id") {
		cols = []string{"id"}
	}
	return &stubRows{cols: cols, data: c.state.rows}, nil
}

func (r stubResult) LastInsertId() (int64, error) { return r.id, nil }
func (r stubResult) RowsAffected() (int64, error) { return r.affected, nil }

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	registerOnce sync.Once
	driverStates sync.Map
)

func openStubDB(t *testing.T) (*sql.DB, *stubDriverState) {
	t.Helper()
	state := &stubDriverState{rowsAffected: 1, lastInsertID: 11}
	name := t.Name()
	driverStates.Store(name, state)
	registerOnce.Do(func() {
		sql.Register("sanctum_stub", &dispatchDriver{})
	})
	db, err := sql.Open("sanctum_stub", name)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, state
}

type dispatchDriver struct{}

func (d *dispatchDriver) Open(dsn string) (driver.Conn, error) {
	v, ok := driverStates.Load(dsn)
	if !ok {
		return nil, errors.New("unknown stub dsn")
	}
	return &stubConn{state: v.(*stubDriverState)}, nil
}

func TestSQLStorePostgresParameterizedQueries(t *testing.T) {
	db, state := openStubDB(t)
	store, err := NewSQLStore(db, DialectPostgres)
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}

	ctx := context.Background()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 1. Create uses $1..$9 and RETURNING id
	state.rows = [][]driver.Value{{int64(42)}}
	created, err := store.Create(ctx, &PersonalAccessToken{
		TokenableType: "User",
		TokenableID:   "7",
		Name:          "cli",
		TokenHash:     HashToken("secret"),
		Abilities:     []string{"read", "write"},
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.ID != 42 {
		t.Fatalf("expected ID 42, got %d", created.ID)
	}
	last := state.calls[len(state.calls)-1]
	if !strings.Contains(last.query, "RETURNING id") || !strings.Contains(last.query, "$9") {
		t.Fatalf("expected Postgres parameterized INSERT RETURNING id, got: %s", last.query)
	}
	if len(last.args) != 9 {
		t.Fatalf("expected 9 bound args, got %d", len(last.args))
	}

	// 2. FindByID decodes JSON abilities and timestamps
	state.rows = [][]driver.Value{{
		int64(42), "User", "7", "cli", HashToken("secret"), `["read","write"]`, nil, nil, now, now,
	}}
	found, err := store.FindByID(ctx, 42)
	if err != nil {
		t.Fatalf("FindByID failed: %v", err)
	}
	if !found.CanAll("read", "write") || found.ID != 42 {
		t.Fatalf("unexpected decoded token: %+v", found)
	}

	// 3. TouchLastUsed enforces throttle predicate in SQL
	if err := store.TouchLastUsed(ctx, 42, now, now.Add(-time.Minute)); err != nil {
		t.Fatalf("TouchLastUsed failed: %v", err)
	}
	last = state.calls[len(state.calls)-1]
	if !strings.Contains(last.query, "last_used_at IS NULL OR last_used_at < $4") {
		t.Fatalf("expected throttled UPDATE predicate, got: %s", last.query)
	}

	// 4. PruneExpired uses batched subquery in Postgres
	pruned, err := store.PruneExpired(ctx, now, 500)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpired failed: count=%d err=%v", pruned, err)
	}
	last = state.calls[len(state.calls)-1]
	if !strings.Contains(last.query, "LIMIT $2") {
		t.Fatalf("expected batched LIMIT $2 prune query, got: %s", last.query)
	}
}

func TestSQLStoreRejectsUnsafeTableName(t *testing.T) {
	db, _ := openStubDB(t)
	store, err := NewSQLStore(db, DialectMySQL, WithTableName("tokens; DROP TABLE users;--"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	if store.table != "personal_access_tokens" {
		t.Fatalf("unsafe table name should have been rejected, got %q", store.table)
	}
}

func TestSQLStoreMySQLAndRemainingOperations(t *testing.T) {
	db, state := openStubDB(t)
	store, err := NewSQLStore(db, DialectMySQL, WithTableName("custom_tokens"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}

	ctx := context.Background()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// MySQL Create uses LastInsertId and ? placeholders
	created, err := store.Create(ctx, &PersonalAccessToken{
		TokenableType: "User",
		TokenableID:   "9",
		Name:          "mysql-token",
		TokenHash:     HashToken("mysql-secret"),
		Abilities:     []string{"*"},
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil || created.ID != 11 {
		t.Fatalf("MySQL Create failed: created=%+v err=%v", created, err)
	}

	// FindByHash
	state.rows = [][]driver.Value{{
		int64(11), "User", "9", "mysql-token", HashToken("mysql-secret"), `["*"]`, now, now.Add(time.Hour), now, now,
	}}
	byHash, err := store.FindByHash(ctx, HashToken("mysql-secret"))
	if err != nil || byHash.ID != 11 || byHash.LastUsedAt == nil || byHash.ExpiresAt == nil {
		t.Fatalf("FindByHash failed: tok=%+v err=%v", byHash, err)
	}

	// ListByTokenable
	state.rows = [][]driver.Value{{
		int64(11), "User", "9", "mysql-token", HashToken("mysql-secret"), `["*"]`, nil, nil, now, now,
	}}
	list, err := store.ListByTokenable(ctx, Tokenable{Type: "User", ID: "9"}, ListOptions{Limit: 10, Offset: 0})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListByTokenable failed: list=%+v err=%v", list, err)
	}

	// DeleteByID (found & not found)
	if err := store.DeleteByID(ctx, 11); err != nil {
		t.Fatalf("DeleteByID failed: %v", err)
	}
	state.rowsAffected = 0
	if err := store.DeleteByID(ctx, 999); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound, got %v", err)
	}

	// DeleteAllByTokenable
	state.rowsAffected = 3
	deleted, err := store.DeleteAllByTokenable(ctx, Tokenable{Type: "User", ID: "9"})
	if err != nil || deleted != 3 {
		t.Fatalf("DeleteAllByTokenable failed: deleted=%d err=%v", deleted, err)
	}

	// MySQL batched PruneExpired uses LIMIT ?
	state.rowsAffected = 2
	pruned, err := store.PruneExpired(ctx, now, 100)
	if err != nil || pruned != 2 {
		t.Fatalf("MySQL PruneExpired failed: pruned=%d err=%v", pruned, err)
	}
	last := state.calls[len(state.calls)-1]
	if !strings.Contains(last.query, "LIMIT ?") {
		t.Fatalf("expected MySQL LIMIT ? query, got: %s", last.query)
	}

	// Unbounded PruneExpired
	if _, err := store.PruneExpired(ctx, now, 0); err != nil {
		t.Fatalf("unbounded PruneExpired failed: %v", err)
	}
}
