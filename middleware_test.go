package sanctum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthenticateAndAbilitiesMiddleware(t *testing.T) {
	store := NewMemoryStore()
	mgr, err := NewManager(store)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	user := Tokenable{Type: "User", ID: "7"}
	created, err := mgr.CreateToken(context.Background(), user, "api", WithAbilities("posts:read", "posts:write"))
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, ok := UserFromContext(r.Context())
		if !ok || gotUser != user {
			t.Errorf("unexpected user in context: %+v (ok=%v)", gotUser, ok)
		}
		w.WriteHeader(http.StatusOK)
	})

	t.Run("missing bearer returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/posts", nil)
		rec := httptest.NewRecorder()
		mgr.Authenticate(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("valid bearer passes Authenticate and RequireAbilities", func(t *testing.T) {
		h := mgr.Authenticate(mgr.RequireAbilities("posts:read", "posts:write")(okHandler))
		req := httptest.NewRequest(http.MethodGet, "/api/posts", nil)
		req.Header.Set("Authorization", "Bearer "+created.PlainTextToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("missing ability fails RequireAbilities with 403", func(t *testing.T) {
		h := mgr.Authenticate(mgr.RequireAbilities("posts:read", "posts:delete")(okHandler))
		req := httptest.NewRequest(http.MethodDelete, "/api/posts/1", nil)
		req.Header.Set("Authorization", "Bearer "+created.PlainTextToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("RequireAnyAbility passes when one ability matches", func(t *testing.T) {
		h := mgr.Authenticate(mgr.RequireAnyAbility("posts:delete", "posts:write")(okHandler))
		req := httptest.NewRequest(http.MethodPost, "/api/posts", nil)
		req.Header.Set("Authorization", "Bearer "+created.PlainTextToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("ActingAs bypasses token store in tests", func(t *testing.T) {
		h := mgr.Authenticate(mgr.RequireAbilities("admin:panel")(okHandler))
		req := ActingAs(httptest.NewRequest(http.MethodGet, "/api/admin", nil), user, "admin:panel")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with ActingAs, got %d", rec.Code)
		}
	})
}

func TestStatefulSPAAndCSRFProtection(t *testing.T) {
	sessionUser := Tokenable{Type: "User", ID: "spa-99"}
	mgr, err := NewManager(
		NewMemoryStore(),
		WithStatefulDomains("app.fasohub.dev", "localhost:5173"),
		WithSessionGuard(SessionGuardFunc(func(_ context.Context, r *http.Request) (Tokenable, error) {
			if c, err := r.Cookie("laravel_session"); err == nil && c.Value == "valid-session" {
				return sessionUser, nil
			}
			return Tokenable{}, ErrUnauthenticated
		})),
	)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, ok := UserFromContext(r.Context())
		if !ok || gotUser != sessionUser {
			t.Errorf("expected session user %+v, got %+v", sessionUser, gotUser)
		}
		w.WriteHeader(http.StatusOK)
	})

	t.Run("GET from stateful domain with valid session succeeds without CSRF header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req.Header.Set("Origin", "https://app.fasohub.dev")
		req.AddCookie(&http.Cookie{Name: "laravel_session", Value: "valid-session"})
		rec := httptest.NewRecorder()

		mgr.Authenticate(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("POST from stateful domain without CSRF header returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/orders", nil)
		req.Header.Set("Origin", "http://localhost:5173")
		req.AddCookie(&http.Cookie{Name: "laravel_session", Value: "valid-session"})
		req.AddCookie(&http.Cookie{Name: "XSRF-TOKEN", Value: "csrf-secret-123"})
		rec := httptest.NewRecorder()

		mgr.Authenticate(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on missing CSRF header, got %d", rec.Code)
		}
	})

	t.Run("POST from stateful domain with matching CSRF cookie and header succeeds", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/orders", nil)
		req.Header.Set("Origin", "http://localhost:5173")
		req.Header.Set("X-XSRF-TOKEN", "csrf-secret-123")
		req.AddCookie(&http.Cookie{Name: "laravel_session", Value: "valid-session"})
		req.AddCookie(&http.Cookie{Name: "XSRF-TOKEN", Value: "csrf-secret-123"})
		rec := httptest.NewRecorder()

		mgr.Authenticate(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid CSRF, got %d", rec.Code)
		}
	})

	t.Run("untrusted origin ignores session cookie and requires bearer token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req.Header.Set("Origin", "https://evil.example.com")
		req.AddCookie(&http.Cookie{Name: "laravel_session", Value: "valid-session"})
		rec := httptest.NewRecorder()

		mgr.Authenticate(okHandler).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for untrusted origin, got %d", rec.Code)
		}
	})
}

func TestManagerCustomOptionsAndHelpers(t *testing.T) {
	var capturedStatus int
	mgr, err := NewManager(
		NewMemoryStore(),
		WithSecretLength(48),
		WithDefaultTTL(30*time.Minute),
		WithCSRFNames("CUSTOM-XSRF", "X-CUSTOM-XSRF"),
		WithTokenExtractor(func(r *http.Request) string {
			return r.Header.Get("X-Api-Token")
		}),
		WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			capturedStatus = status
			w.WriteHeader(status)
		}),
	)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	user := Tokenable{Type: "User", ID: "55"}
	created, err := mgr.CreateToken(context.Background(), user, "custom", WithTTL(15*time.Minute))
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	if created.AccessToken.ExpiresAt == nil {
		t.Fatal("expected ExpiresAt to be set")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.Header.Set("X-Api-Token", created.PlainTextToken)
	rec := httptest.NewRecorder()

	handler := mgr.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := TokenFromContext(r.Context())
		if !ok || tok.ID != created.AccessToken.ID {
			t.Errorf("expected token in context, got %+v", tok)
		}
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// Custom error handler invoked on unauthenticated request
	req2 := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if capturedStatus != http.StatusUnauthorized {
		t.Fatalf("expected custom error handler status 401, got %d", capturedStatus)
	}
}
