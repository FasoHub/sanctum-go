package sanctum

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type contextKey int

const (
	ctxKeyToken contextKey = iota + 1
	ctxKeyUser
)

// TokenFromContext retrieves the authenticated PersonalAccessToken from ctx, if present.
func TokenFromContext(ctx context.Context) (*PersonalAccessToken, bool) {
	tok, ok := ctx.Value(ctxKeyToken).(*PersonalAccessToken)
	return tok, ok && tok != nil
}

// UserFromContext retrieves the authenticated Tokenable identity from ctx, if present.
func UserFromContext(ctx context.Context) (Tokenable, bool) {
	user, ok := ctx.Value(ctxKeyUser).(Tokenable)
	return user, ok && user.ID != ""
}

// WithAuthContext returns a derived context carrying the authenticated user and token.
func WithAuthContext(ctx context.Context, user Tokenable, token *PersonalAccessToken) context.Context {
	ctx = context.WithValue(ctx, ctxKeyUser, user)
	if token != nil {
		ctx = context.WithValue(ctx, ctxKeyToken, token)
	}
	return ctx
}

// ActingAsContext returns a context authenticated as tokenable with a transient token
// holding the specified abilities (defaults to ["*"] if none are provided).
// Designed for unit and handler tests without hitting a database.
func ActingAsContext(ctx context.Context, tokenable Tokenable, abilities ...string) context.Context {
	if len(abilities) == 0 {
		abilities = []string{WildcardAbility}
	}
	transient := &PersonalAccessToken{
		ID:            0,
		TokenableType: tokenable.Type,
		TokenableID:   tokenable.ID,
		Name:          "acting-as-transient",
		Abilities:     abilities,
	}
	return WithAuthContext(ctx, tokenable, transient)
}

// ActingAs clones r with an authenticated Sanctum context for testing protected handlers.
func ActingAs(r *http.Request, tokenable Tokenable, abilities ...string) *http.Request {
	return r.WithContext(ActingAsContext(r.Context(), tokenable, abilities...))
}

// DefaultBearerExtractor extracts a bearer token from the Authorization HTTP header.
func DefaultBearerExtractor(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

// DefaultErrorHandler writes a minimal JSON error payload without leaking internal details.
func DefaultErrorHandler(w http.ResponseWriter, _ *http.Request, status int, _ error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sanctum"`)
	}
	w.WriteHeader(status)
	msg := http.StatusText(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": msg,
	})
}

// IsStatefulRequest reports whether r originates from a configured first-party SPA domain
// based on the Origin or Referer header.
func (m *Manager) IsStatefulRequest(r *http.Request) bool {
	if len(m.statefulDomains) == 0 {
		return false
	}

	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return false
	}

	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}

	hostWithPort := strings.ToLower(u.Host)
	hostOnly := strings.ToLower(u.Hostname())
	for _, domain := range m.statefulDomains {
		if domain == hostWithPort || domain == hostOnly {
			return true
		}
	}
	return false
}

// ValidateCSRF checks the double-submit CSRF cookie against the CSRF header in constant time
// for state-changing HTTP methods (POST, PUT, PATCH, DELETE).
func (m *Manager) ValidateCSRF(r *http.Request) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return nil
	}

	cookie, err := r.Cookie(m.csrfCookieName)
	if err != nil || cookie.Value == "" {
		return ErrCSRFMismatch
	}
	header := r.Header.Get(m.csrfHeaderName)
	if header == "" {
		return ErrCSRFMismatch
	}
	decodedCookie, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		return ErrCSRFMismatch
	}
	if len(decodedCookie) != len(header) ||
		subtle.ConstantTimeCompare([]byte(decodedCookie), []byte(header)) != 1 {
		return ErrCSRFMismatch
	}
	return nil
}

// Authenticate returns an HTTP middleware compatible with net/http and Laravel Go.
//
// Authentication resolution order (matching Laravel Sanctum):
//  1. If the request already carries an authenticated context (e.g. ActingAs in tests), pass through.
//  2. If the request comes from a configured stateful SPA domain and a SessionGuard is set,
//     validate CSRF for mutating methods and delegate to the SessionGuard (granting wildcard abilities).
//  3. Otherwise extract and authenticate the Bearer personal access token.
func (m *Manager) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			next.ServeHTTP(w, r)
			return
		}

		// First-party SPA stateful authentication path.
		if m.sessionGuard != nil && m.IsStatefulRequest(r) {
			if err := m.ValidateCSRF(r); err != nil {
				m.errorHandler(w, r, http.StatusForbidden, err)
				return
			}
			user, err := m.sessionGuard.AuthenticateSession(r.Context(), r)
			if err == nil && user.ID != "" {
				transient := &PersonalAccessToken{
					TokenableType: user.Type,
					TokenableID:   user.ID,
					Name:          "spa-session",
					Abilities:     []string{WildcardAbility},
				}
				next.ServeHTTP(w, r.WithContext(WithAuthContext(r.Context(), user, transient)))
				return
			}
			// Fall through to Bearer token if no active SPA session was found.
			if err != nil && !errors.Is(err, ErrUnauthenticated) {
				m.errorHandler(w, r, http.StatusUnauthorized, err)
				return
			}
		}

		// Stateless Bearer personal access token path.
		raw := m.tokenExtractor(r)
		if raw == "" {
			m.errorHandler(w, r, http.StatusUnauthorized, ErrUnauthenticated)
			return
		}

		tok, err := m.AuthenticateToken(r.Context(), raw)
		if err != nil {
			m.errorHandler(w, r, http.StatusUnauthorized, err)
			return
		}

		ctx := WithAuthContext(r.Context(), tok.Tokenable(), tok)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAbilities enforces that the authenticated token grants ALL specified abilities (AND semantics).
// Equivalent to Laravel Sanctum's `abilities:...` middleware.
func (m *Manager) RequireAbilities(abilities ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := TokenFromContext(r.Context())
			if !ok {
				m.errorHandler(w, r, http.StatusUnauthorized, ErrUnauthenticated)
				return
			}
			if !tok.CanAll(abilities...) {
				m.errorHandler(w, r, http.StatusForbidden, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyAbility enforces that the authenticated token grants AT LEAST ONE of the specified abilities (OR semantics).
// Equivalent to Laravel Sanctum's `ability:...` middleware.
func (m *Manager) RequireAnyAbility(abilities ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := TokenFromContext(r.Context())
			if !ok {
				m.errorHandler(w, r, http.StatusUnauthorized, ErrUnauthenticated)
				return
			}
			if !tok.CanAny(abilities...) {
				m.errorHandler(w, r, http.StatusForbidden, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
