package sanctum

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// SessionGuard authenticates first-party stateful SPA requests using a session cookie
// (for example Laravel Go's auth.Session guard). It returns the authenticated Tokenable
// or ErrUnauthenticated if no valid session exists.
type SessionGuard interface {
	AuthenticateSession(ctx context.Context, r *http.Request) (Tokenable, error)
}

// SessionGuardFunc adapts a function into a SessionGuard.
type SessionGuardFunc func(ctx context.Context, r *http.Request) (Tokenable, error)

// AuthenticateSession calls f(ctx, r).
func (f SessionGuardFunc) AuthenticateSession(ctx context.Context, r *http.Request) (Tokenable, error) {
	return f(ctx, r)
}

// TokenExtractor extracts a raw bearer token string from an incoming HTTP request.
type TokenExtractor func(r *http.Request) string

// ErrorHandler writes an HTTP error response when authentication or authorization fails.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, err error)

// Manager orchestrates Sanctum token creation, verification, revocation, pruning,
// and HTTP authentication/authorization middleware.
type Manager struct {
	store            TokenStore
	tokenPrefix      string
	secretChars      int
	defaultTTL       time.Duration
	lastUsedThrottle time.Duration
	clock            func() time.Time
	statefulDomains  []string
	sessionGuard     SessionGuard
	csrfCookieName   string
	csrfHeaderName   string
	tokenExtractor   TokenExtractor
	errorHandler     ErrorHandler
}

// ManagerOption configures a Manager instance.
type ManagerOption func(*Manager)

// WithTokenPrefix configures an optional secret prefix (for example "fh_" for secret scanning).
func WithTokenPrefix(prefix string) ManagerOption {
	return func(m *Manager) {
		m.tokenPrefix = prefix
	}
}

// WithSecretLength sets the random secret length in base62 characters (minimum 32, default 40).
func WithSecretLength(length int) ManagerOption {
	return func(m *Manager) {
		if length >= 32 {
			m.secretChars = length
		}
	}
}

// WithDefaultTTL sets a default expiration duration applied when CreateToken does not specify one.
func WithDefaultTTL(ttl time.Duration) ManagerOption {
	return func(m *Manager) {
		if ttl > 0 {
			m.defaultTTL = ttl
		}
	}
}

// WithLastUsedThrottle configures how often last_used_at is persisted to the store.
// Default is 60 seconds to prevent row-lock contention under high concurrency.
// Set to 0 to update on every request, or a negative value to disable updates.
func WithLastUsedThrottle(d time.Duration) ManagerOption {
	return func(m *Manager) {
		m.lastUsedThrottle = d
	}
}

// WithClock overrides the time source (useful for deterministic testing).
func WithClock(clock func() time.Time) ManagerOption {
	return func(m *Manager) {
		if clock != nil {
			m.clock = clock
		}
	}
}

// WithStatefulDomains configures the allowed first-party SPA domains (host or host:port).
func WithStatefulDomains(domains ...string) ManagerOption {
	return func(m *Manager) {
		cleaned := make([]string, 0, len(domains))
		for _, d := range domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				cleaned = append(cleaned, d)
			}
		}
		m.statefulDomains = cleaned
	}
}

// WithSessionGuard registers a session guard used for first-party stateful SPA requests.
func WithSessionGuard(guard SessionGuard) ManagerOption {
	return func(m *Manager) {
		m.sessionGuard = guard
	}
}

// WithCSRFNames overrides the cookie and header names used for SPA CSRF double-submit validation.
// Defaults are "XSRF-TOKEN" and "X-XSRF-TOKEN" (matching Laravel Sanctum).
func WithCSRFNames(cookieName, headerName string) ManagerOption {
	return func(m *Manager) {
		if cookieName != "" {
			m.csrfCookieName = cookieName
		}
		if headerName != "" {
			m.csrfHeaderName = headerName
		}
	}
}

// WithTokenExtractor overrides how the raw bearer token is extracted from an HTTP request.
func WithTokenExtractor(extractor TokenExtractor) ManagerOption {
	return func(m *Manager) {
		if extractor != nil {
			m.tokenExtractor = extractor
		}
	}
}

// WithErrorHandler overrides how HTTP 401/403 responses are written by middlewares.
func WithErrorHandler(handler ErrorHandler) ManagerOption {
	return func(m *Manager) {
		if handler != nil {
			m.errorHandler = handler
		}
	}
}

// NewManager creates a Sanctum Manager backed by store.
func NewManager(store TokenStore, opts ...ManagerOption) (*Manager, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: TokenStore must not be nil", ErrInvalidInput)
	}
	m := &Manager{
		store:            store,
		secretChars:      defaultSecretChars,
		lastUsedThrottle: 60 * time.Second,
		clock:            func() time.Time { return time.Now().UTC() },
		csrfCookieName:   "XSRF-TOKEN",
		csrfHeaderName:   "X-XSRF-TOKEN",
		tokenExtractor:   DefaultBearerExtractor,
		errorHandler:     DefaultErrorHandler,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// CreateToken generates a cryptographically secure personal access token,
// persists only its SHA-256 hash, and returns the plaintext token once.
func (m *Manager) CreateToken(ctx context.Context, tokenable Tokenable, name string, opts ...CreateTokenOption) (*NewAccessToken, error) {
	if err := tokenable.Validate(); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return nil, fmt.Errorf("%w: token name must be between 1 and 255 characters", ErrInvalidInput)
	}

	cfg := createTokenConfig{
		abilities: []string{WildcardAbility},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	now := m.clock().UTC()
	if cfg.expiresAt == nil && m.defaultTTL > 0 {
		exp := now.Add(m.defaultTTL)
		cfg.expiresAt = &exp
	}

	rawRandom, err := GenerateSecret(m.secretChars)
	if err != nil {
		return nil, err
	}
	secret := m.tokenPrefix + rawRandom
	digest := HashToken(secret)

	record := &PersonalAccessToken{
		TokenableType: tokenable.Type,
		TokenableID:   tokenable.ID,
		Name:          name,
		TokenHash:     digest,
		Abilities:     cfg.abilities,
		ExpiresAt:     cfg.expiresAt,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	stored, err := m.store.Create(ctx, record)
	if err != nil {
		return nil, fmt.Errorf("sanctum: persist token: %w", err)
	}

	return &NewAccessToken{
		AccessToken:    stored,
		PlainTextToken: FormatPlainTextToken(stored.ID, secret),
	}, nil
}

// AuthenticateToken validates a plaintext bearer token ("<id>|<secret>" or raw "<secret>"),
// checks its SHA-256 hash in constant time, enforces expiration, and updates last_used_at
// according to the configured throttle window.
func (m *Manager) AuthenticateToken(ctx context.Context, plainTextToken string) (*PersonalAccessToken, error) {
	parsed, err := ParsePlainTextToken(plainTextToken)
	if err != nil {
		return nil, ErrInvalidToken
	}

	var stored *PersonalAccessToken
	if parsed.HasID {
		stored, err = m.store.FindByID(ctx, parsed.ID)
		if err != nil {
			if errors.Is(err, ErrTokenNotFound) {
				return nil, ErrInvalidToken
			}
			return nil, fmt.Errorf("sanctum: lookup token by id: %w", err)
		}
		if !VerifyTokenHash(parsed.Secret, stored.TokenHash) {
			return nil, ErrInvalidToken
		}
	} else {
		digest := HashToken(parsed.Secret)
		stored, err = m.store.FindByHash(ctx, digest)
		if err != nil {
			if errors.Is(err, ErrTokenNotFound) {
				return nil, ErrInvalidToken
			}
			return nil, fmt.Errorf("sanctum: lookup token by hash: %w", err)
		}
		if !VerifyTokenHash(parsed.Secret, stored.TokenHash) {
			return nil, ErrInvalidToken
		}
	}

	now := m.clock().UTC()
	if stored.IsExpired(now) {
		return nil, ErrTokenExpired
	}

	if m.lastUsedThrottle >= 0 {
		threshold := now.Add(-m.lastUsedThrottle)
		if stored.LastUsedAt == nil || stored.LastUsedAt.Before(threshold) {
			if err := m.store.TouchLastUsed(ctx, stored.ID, now, threshold); err != nil {
				return nil, fmt.Errorf("sanctum: update last_used_at: %w", err)
			}
			updated := now
			stored.LastUsedAt = &updated
		}
	}

	return stored, nil
}

// RevokeToken deletes a single token by its ID.
func (m *Manager) RevokeToken(ctx context.Context, tokenID int64) error {
	if tokenID <= 0 {
		return ErrInvalidInput
	}
	return m.store.DeleteByID(ctx, tokenID)
}

// RevokeAllTokens deletes all tokens owned by tokenable.
func (m *Manager) RevokeAllTokens(ctx context.Context, tokenable Tokenable) (int64, error) {
	if err := tokenable.Validate(); err != nil {
		return 0, err
	}
	return m.store.DeleteAllByTokenable(ctx, tokenable)
}

// ListTokens lists tokens owned by tokenable.
func (m *Manager) ListTokens(ctx context.Context, tokenable Tokenable, opts ListOptions) ([]PersonalAccessToken, error) {
	if err := tokenable.Validate(); err != nil {
		return nil, err
	}
	return m.store.ListByTokenable(ctx, tokenable, opts)
}

// PruneExpired removes expired tokens older than `before`, bounded by batchSize when > 0.
func (m *Manager) PruneExpired(ctx context.Context, before time.Time, batchSize int) (int64, error) {
	return m.store.PruneExpired(ctx, before.UTC(), batchSize)
}
