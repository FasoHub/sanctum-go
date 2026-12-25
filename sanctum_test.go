package sanctum

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInfo(t *testing.T) {
	info := Info()
	if info.Name != "sanctum-go" {
		t.Fatalf("expected package name %q, got %q", "sanctum-go", info.Name)
	}
	if info.PHPReference != "laravel/sanctum" {
		t.Fatalf("expected PHP reference %q, got %q", "laravel/sanctum", info.PHPReference)
	}
	if info.Target != "laravel-go" {
		t.Fatalf("expected target %q, got %q", "laravel-go", info.Target)
	}
	if info.Version == "" {
		t.Fatal("expected non-empty version")
	}
}

func TestParsePlainTextToken(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		wantErr    bool
		wantHasID  bool
		wantID     int64
		wantSecret string
	}{
		{name: "valid id and secret", input: "42|abcDEF123456", wantHasID: true, wantID: 42, wantSecret: "abcDEF123456"},
		{name: "valid raw secret", input: "rawSecretWithoutPipe", wantHasID: false, wantSecret: "rawSecretWithoutPipe"},
		{name: "empty", input: "", wantErr: true},
		{name: "leading space", input: " 1|secret", wantErr: true},
		{name: "trailing space", input: "1|secret ", wantErr: true},
		{name: "missing id", input: "|secret", wantErr: true},
		{name: "missing secret", input: "1|", wantErr: true},
		{name: "non-numeric id", input: "abc|secret", wantErr: true},
		{name: "zero id", input: "0|secret", wantErr: true},
		{name: "negative id", input: "-5|secret", wantErr: true},
		{name: "multiple pipes", input: "1|sec|ret", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePlainTextToken(tc.input)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("expected ErrInvalidToken, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.HasID != tc.wantHasID || got.ID != tc.wantID || got.Secret != tc.wantSecret {
				t.Fatalf("got %+v, want hasID=%v id=%d secret=%q", got, tc.wantHasID, tc.wantID, tc.wantSecret)
			}
		})
	}
}

func TestHashAndVerifyToken(t *testing.T) {
	secret, err := GenerateSecret(40)
	if err != nil {
		t.Fatalf("GenerateSecret failed: %v", err)
	}
	if len(secret) != 40 {
		t.Fatalf("expected 40 chars, got %d", len(secret))
	}

	digest := HashToken(secret)
	if len(digest) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(digest))
	}
	if !VerifyTokenHash(secret, digest) {
		t.Fatal("expected matching secret to verify")
	}
	if VerifyTokenHash(secret+"x", digest) {
		t.Fatal("expected tampered secret to fail verification")
	}
	if VerifyTokenHash("", digest) || VerifyTokenHash(secret, "short") {
		t.Fatal("expected empty/malformed inputs to fail verification")
	}
}

func TestAbilities(t *testing.T) {
	wildcard := &PersonalAccessToken{Abilities: []string{"*"}}
	if !wildcard.Can("posts:delete") || wildcard.Cant("posts:delete") {
		t.Fatal("wildcard token should grant any ability")
	}
	if !wildcard.CanAll("a", "b") || !wildcard.CanAny("a", "b") {
		t.Fatal("wildcard token should satisfy CanAll and CanAny")
	}
	if wildcard.CanAll() || wildcard.CanAny() || wildcard.Can("") {
		t.Fatal("empty ability queries must return false")
	}

	scoped := &PersonalAccessToken{Abilities: []string{"posts:read", "posts:write"}}
	if !scoped.Can("posts:read") || !scoped.Cant("posts:delete") {
		t.Fatal("scoped abilities mismatch")
	}
	if !scoped.CanAll("posts:read", "posts:write") {
		t.Fatal("expected CanAll to pass for granted abilities")
	}
	if scoped.CanAll("posts:read", "posts:delete") {
		t.Fatal("expected CanAll to fail when one ability is missing")
	}
	if !scoped.CanAny("posts:delete", "posts:write") {
		t.Fatal("expected CanAny to pass when one ability matches")
	}
	if scoped.CanAny("billing:read", "posts:delete") {
		t.Fatal("expected CanAny to fail when no ability matches")
	}
}

func TestManagerLifecycleAndThrottling(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	store := NewMemoryStore()
	mgr, err := NewManager(
		store,
		WithTokenPrefix("fh_"),
		WithClock(clock),
		WithLastUsedThrottle(60*time.Second),
	)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	ctx := context.Background()
	user := Tokenable{Type: "App\\Models\\User", ID: "user-42"}

	created, err := mgr.CreateToken(
		ctx,
		user,
		"mobile-client",
		WithAbilities("orders:read", "orders:write"),
		WithExpiresAt(now.Add(10*time.Minute)),
	)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	if !strings.HasPrefix(created.PlainTextToken, fmt.Sprintf("%d|fh_", created.AccessToken.ID)) {
		t.Fatalf("unexpected token format: %q", created.PlainTextToken)
	}
	// Stored token must only hold the SHA-256 hex digest, never the plaintext.
	if created.AccessToken.TokenHash == created.PlainTextToken || len(created.AccessToken.TokenHash) != 64 {
		t.Fatalf("token hash is not a valid SHA-256 digest: %q", created.AccessToken.TokenHash)
	}

	// 1. Authenticate with "<id>|<secret>"
	authed, err := mgr.AuthenticateToken(ctx, created.PlainTextToken)
	if err != nil {
		t.Fatalf("AuthenticateToken failed: %v", err)
	}
	if authed.Tokenable() != user {
		t.Fatalf("got user %+v, want %+v", authed.Tokenable(), user)
	}
	if authed.LastUsedAt == nil || !authed.LastUsedAt.Equal(now) {
		t.Fatalf("expected last_used_at=%v, got %v", now, authed.LastUsedAt)
	}

	// 2. Authenticate with raw "<secret>" fallback (without ID prefix)
	_, rawSecret, _ := strings.Cut(created.PlainTextToken, "|")
	now = now.Add(30 * time.Second) // inside 60s throttle window
	authed2, err := mgr.AuthenticateToken(ctx, rawSecret)
	if err != nil {
		t.Fatalf("AuthenticateToken raw secret failed: %v", err)
	}
	// Because 30s < 60s throttle, last_used_at should NOT have been rewritten yet.
	if !authed2.LastUsedAt.Equal(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected throttled last_used_at to remain unchanged, got %v", authed2.LastUsedAt)
	}

	// 3. Advance past throttle window -> last_used_at updates
	now = now.Add(61 * time.Second)
	authed3, err := mgr.AuthenticateToken(ctx, created.PlainTextToken)
	if err != nil {
		t.Fatalf("AuthenticateToken after throttle failed: %v", err)
	}
	if !authed3.LastUsedAt.Equal(now) {
		t.Fatalf("expected last_used_at=%v after throttle window, got %v", now, authed3.LastUsedAt)
	}

	// 4. Tampered token rejected
	if _, err := mgr.AuthenticateToken(ctx, created.PlainTextToken+"tampered"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered secret, got %v", err)
	}

	// 5. Expiration enforced
	now = now.Add(15 * time.Minute)
	if _, err := mgr.AuthenticateToken(ctx, created.PlainTextToken); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// 6. PruneExpired deletes expired token
	pruned, err := mgr.PruneExpired(ctx, now, 100)
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned token, got count=%d err=%v", pruned, err)
	}
}

func TestManagerRevokeAndListPagination(t *testing.T) {
	store := NewMemoryStore()
	mgr, err := NewManager(store)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	ctx := context.Background()
	user := Tokenable{Type: "User", ID: "100"}

	var ids []int64
	for i := 1; i <= 5; i++ {
		tok, err := mgr.CreateToken(ctx, user, fmt.Sprintf("device-%d", i))
		if err != nil {
			t.Fatalf("CreateToken %d failed: %v", i, err)
		}
		ids = append(ids, tok.AccessToken.ID)
	}

	page, err := mgr.ListTokens(ctx, user, ListOptions{Limit: 2, Offset: 1})
	if err != nil {
		t.Fatalf("ListTokens failed: %v", err)
	}
	if len(page) != 2 || page[0].ID != ids[3] || page[1].ID != ids[2] {
		t.Fatalf("unexpected page order/content: %+v", page)
	}

	if err := mgr.RevokeToken(ctx, ids[0]); err != nil {
		t.Fatalf("RevokeToken failed: %v", err)
	}

	deleted, err := mgr.RevokeAllTokens(ctx, user)
	if err != nil || deleted != 4 {
		t.Fatalf("expected 4 remaining tokens revoked, got %d (err=%v)", deleted, err)
	}
}

func TestManagerConcurrentAccess(t *testing.T) {
	store := NewMemoryStore()
	mgr, err := NewManager(store, WithLastUsedThrottle(0))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	ctx := context.Background()
	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			user := Tokenable{Type: "User", ID: fmt.Sprintf("u-%d", idx)}
			tok, err := mgr.CreateToken(ctx, user, "concurrent", WithAbilities("read"))
			if err != nil {
				errCh <- err
				return
			}
			for j := 0; j < 10; j++ {
				if _, err := mgr.AuthenticateToken(ctx, tok.PlainTextToken); err != nil {
					errCh <- err
					return
				}
			}
			if err := mgr.RevokeToken(ctx, tok.AccessToken.ID); err != nil {
				errCh <- err
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}
}

func BenchmarkCreateToken(b *testing.B) {
	mgr, _ := NewManager(NewMemoryStore())
	ctx := context.Background()
	user := Tokenable{Type: "User", ID: "bench"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := mgr.CreateToken(ctx, user, "bench-token"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthenticateToken(b *testing.B) {
	mgr, _ := NewManager(NewMemoryStore(), WithLastUsedThrottle(time.Hour))
	ctx := context.Background()
	tok, err := mgr.CreateToken(ctx, Tokenable{Type: "User", ID: "bench"}, "bench-token")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := mgr.AuthenticateToken(ctx, tok.PlainTextToken); err != nil {
			b.Fatal(err)
		}
	}
}
