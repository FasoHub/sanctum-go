// Package sanctum provides the FasoHub Laravel Go port of laravel/sanctum.
//
// It implements secure personal access tokens (SHA-256 hashed at rest,
// constant-time verified), token abilities/scopes, expiration and pruning,
// stateful SPA authentication with CSRF protection, net/http middlewares,
// parameterized SQL persistence with reversible migrations, and ActingAs
// test helpers.
package sanctum

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Version is the current semantic version of the package.
const Version = "0.1.0"

// PackageInfo describes the package metadata and Laravel PHP reference.
type PackageInfo struct {
	Name         string
	Version      string
	PHPReference string
	Target       string
}

// Info returns the static metadata for this FasoHub package.
func Info() PackageInfo {
	return PackageInfo{
		Name:         "sanctum-go",
		Version:      Version,
		PHPReference: "laravel/sanctum",
		Target:       "laravel-go",
	}
}

// Sentinel errors returned by Sanctum operations.
var (
	ErrInvalidToken    = errors.New("sanctum: invalid token format or digest")
	ErrTokenNotFound   = errors.New("sanctum: token not found")
	ErrTokenExpired    = errors.New("sanctum: token expired")
	ErrUnauthenticated = errors.New("sanctum: unauthenticated")
	ErrForbidden       = errors.New("sanctum: insufficient token abilities")
	ErrInvalidInput    = errors.New("sanctum: invalid input")
	ErrCSRFMismatch    = errors.New("sanctum: csrf token mismatch")
)

// WildcardAbility grants permission for any ability check, matching Laravel Sanctum's `["*"]`.
const WildcardAbility = "*"

// Tokenable identifies an entity (typically a user or service model) that owns access tokens.
type Tokenable struct {
	Type string
	ID   string
}

// Validate checks that the tokenable identity is well-formed.
func (t Tokenable) Validate() error {
	if strings.TrimSpace(t.Type) == "" {
		return errors.Join(ErrInvalidInput, errors.New("tokenable type must not be empty"))
	}
	if len(t.Type) > 255 {
		return errors.Join(ErrInvalidInput, errors.New("tokenable type exceeds 255 characters"))
	}
	if strings.TrimSpace(t.ID) == "" {
		return errors.Join(ErrInvalidInput, errors.New("tokenable id must not be empty"))
	}
	if len(t.ID) > 64 {
		return errors.Join(ErrInvalidInput, errors.New("tokenable id exceeds 64 characters"))
	}
	return nil
}

// PersonalAccessToken represents a persisted Sanctum personal access token record.
// TokenHash holds the lowercase 64-char SHA-256 hex digest — never the plaintext secret.
type PersonalAccessToken struct {
	ID            int64
	TokenableType string
	TokenableID   string
	Name          string
	TokenHash     string
	Abilities     []string
	LastUsedAt    *time.Time
	ExpiresAt     *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Tokenable returns the owner identity associated with this token.
func (t *PersonalAccessToken) Tokenable() Tokenable {
	if t == nil {
		return Tokenable{}
	}
	return Tokenable{
		Type: t.TokenableType,
		ID:   t.TokenableID,
	}
}

// IsExpired reports whether the token is expired at the given reference time.
func (t *PersonalAccessToken) IsExpired(now time.Time) bool {
	if t == nil || t.ExpiresAt == nil {
		return false
	}
	return !t.ExpiresAt.After(now)
}

// Can reports whether the token grants the specified ability.
// A wildcard ability ("*") grants all abilities.
func (t *PersonalAccessToken) Can(ability string) bool {
	if t == nil || ability == "" {
		return false
	}
	for _, a := range t.Abilities {
		if a == WildcardAbility || a == ability {
			return true
		}
	}
	return false
}

// Cant reports whether the token lacks the specified ability.
func (t *PersonalAccessToken) Cant(ability string) bool {
	return !t.Can(ability)
}

// CanAll reports whether the token grants every ability in the list (AND semantics).
// Returns false if abilities is empty.
func (t *PersonalAccessToken) CanAll(abilities ...string) bool {
	if t == nil || len(abilities) == 0 {
		return false
	}
	for _, ability := range abilities {
		if !t.Can(ability) {
			return false
		}
	}
	return true
}

// CanAny reports whether the token grants at least one ability in the list (OR semantics).
// Returns false if abilities is empty.
func (t *PersonalAccessToken) CanAny(abilities ...string) bool {
	if t == nil || len(abilities) == 0 {
		return false
	}
	for _, ability := range abilities {
		if t.Can(ability) {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of the token record so callers cannot mutate store state.
func (t *PersonalAccessToken) Clone() *PersonalAccessToken {
	if t == nil {
		return nil
	}
	cp := *t
	if t.Abilities != nil {
		cp.Abilities = slices.Clone(t.Abilities)
	}
	if t.LastUsedAt != nil {
		lu := *t.LastUsedAt
		cp.LastUsedAt = &lu
	}
	if t.ExpiresAt != nil {
		exp := *t.ExpiresAt
		cp.ExpiresAt = &exp
	}
	return &cp
}

// NewAccessToken is returned exactly once upon token creation.
// PlainTextToken must be transmitted securely to the caller and never stored in plaintext.
type NewAccessToken struct {
	AccessToken    *PersonalAccessToken
	PlainTextToken string
}

// CreateTokenOption customizes a newly created personal access token.
type CreateTokenOption func(*createTokenConfig)

type createTokenConfig struct {
	abilities []string
	expiresAt *time.Time
}

// WithAbilities sets the list of abilities granted to the token.
// Passing nil or no option defaults to ["*"] (matching Laravel Sanctum).
func WithAbilities(abilities ...string) CreateTokenOption {
	return func(c *createTokenConfig) {
		c.abilities = slices.Clone(abilities)
	}
}

// WithExpiresAt sets an explicit expiration timestamp on the token.
func WithExpiresAt(expiresAt time.Time) CreateTokenOption {
	return func(c *createTokenConfig) {
		exp := expiresAt.UTC()
		c.expiresAt = &exp
	}
}

// WithTTL sets a relative time-to-live for the token from creation time.
func WithTTL(ttl time.Duration) CreateTokenOption {
	return func(c *createTokenConfig) {
		if ttl > 0 {
			exp := time.Now().UTC().Add(ttl)
			c.expiresAt = &exp
		}
	}
}
