package sanctum

import (
	"context"
	"slices"
	"sync"
	"time"
)

// ListOptions controls pagination when listing tokens for a Tokenable.
type ListOptions struct {
	Limit  int
	Offset int
}

// TokenStore defines the persistence contract for Sanctum personal access tokens.
// All implementations must be safe for concurrent use by multiple goroutines.
type TokenStore interface {
	// Create persists a new token record and returns the stored record with its assigned ID.
	Create(ctx context.Context, token *PersonalAccessToken) (*PersonalAccessToken, error)

	// FindByID retrieves a token by its primary key. Returns ErrTokenNotFound if absent.
	FindByID(ctx context.Context, id int64) (*PersonalAccessToken, error)

	// FindByHash retrieves a token by its SHA-256 hex digest. Returns ErrTokenNotFound if absent.
	FindByHash(ctx context.Context, tokenHash string) (*PersonalAccessToken, error)

	// ListByTokenable lists tokens owned by the given Tokenable ordered by newest first.
	ListByTokenable(ctx context.Context, tokenable Tokenable, opts ListOptions) ([]PersonalAccessToken, error)

	// TouchLastUsed updates last_used_at only when null or older than minThreshold.
	// This avoids unnecessary write lock contention on high-RPS APIs.
	TouchLastUsed(ctx context.Context, id int64, usedAt time.Time, minThreshold time.Time) error

	// DeleteByID revokes a single token by ID. Returns ErrTokenNotFound if absent.
	DeleteByID(ctx context.Context, id int64) error

	// DeleteAllByTokenable revokes all tokens owned by the given Tokenable and returns the count deleted.
	DeleteAllByTokenable(ctx context.Context, tokenable Tokenable) (int64, error)

	// PruneExpired deletes up to batchSize tokens expired before `before` and returns the count deleted.
	// If batchSize <= 0, all expired tokens before `before` are deleted.
	PruneExpired(ctx context.Context, before time.Time, batchSize int) (int64, error)
}

// MemoryStore is an in-memory, concurrency-safe TokenStore implementation suitable
// for tests, local development, and ephemeral services.
type MemoryStore struct {
	mu     sync.RWMutex
	nextID int64
	byID   map[int64]*PersonalAccessToken
	byHash map[string]int64
}

// NewMemoryStore returns an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nextID: 1,
		byID:   make(map[int64]*PersonalAccessToken),
		byHash: make(map[string]int64),
	}
}

// Create stores a copy of token and assigns an auto-incrementing ID.
func (s *MemoryStore) Create(ctx context.Context, token *PersonalAccessToken) (*PersonalAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if token == nil {
		return nil, ErrInvalidInput
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.byHash[token.TokenHash]; exists {
		return nil, ErrInvalidInput
	}

	cp := token.Clone()
	cp.ID = s.nextID
	s.nextID++

	s.byID[cp.ID] = cp
	s.byHash[cp.TokenHash] = cp.ID
	return cp.Clone(), nil
}

// FindByID returns a copy of the token with the given ID.
func (s *MemoryStore) FindByID(ctx context.Context, id int64) (*PersonalAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	tok, ok := s.byID[id]
	if !ok {
		return nil, ErrTokenNotFound
	}
	return tok.Clone(), nil
}

// FindByHash returns a copy of the token with the given SHA-256 hex digest.
func (s *MemoryStore) FindByHash(ctx context.Context, tokenHash string) (*PersonalAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	id, ok := s.byHash[tokenHash]
	if !ok {
		return nil, ErrTokenNotFound
	}
	return s.byID[id].Clone(), nil
}

// ListByTokenable returns paginated tokens owned by tokenable sorted by ID descending.
func (s *MemoryStore) ListByTokenable(ctx context.Context, tokenable Tokenable, opts ListOptions) ([]PersonalAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]PersonalAccessToken, 0)
	for _, tok := range s.byID {
		if tok.TokenableType == tokenable.Type && tok.TokenableID == tokenable.ID {
			matched = append(matched, *tok.Clone())
		}
	}

	slices.SortFunc(matched, func(a, b PersonalAccessToken) int {
		if a.ID > b.ID {
			return -1
		}
		if a.ID < b.ID {
			return 1
		}
		return 0
	})

	start := opts.Offset
	if start < 0 {
		start = 0
	}
	if start >= len(matched) {
		return []PersonalAccessToken{}, nil
	}

	end := len(matched)
	if opts.Limit > 0 && start+opts.Limit < end {
		end = start + opts.Limit
	}
	return matched[start:end], nil
}

// TouchLastUsed updates last_used_at if it is nil or earlier than minThreshold.
func (s *MemoryStore) TouchLastUsed(ctx context.Context, id int64, usedAt time.Time, minThreshold time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tok, ok := s.byID[id]
	if !ok {
		return ErrTokenNotFound
	}
	if tok.LastUsedAt == nil || tok.LastUsedAt.Before(minThreshold) {
		u := usedAt.UTC()
		tok.LastUsedAt = &u
		tok.UpdatedAt = u
	}
	return nil
}

// DeleteByID removes the token with the given ID.
func (s *MemoryStore) DeleteByID(ctx context.Context, id int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tok, ok := s.byID[id]
	if !ok {
		return ErrTokenNotFound
	}
	delete(s.byHash, tok.TokenHash)
	delete(s.byID, id)
	return nil
}

// DeleteAllByTokenable revokes all tokens belonging to tokenable.
func (s *MemoryStore) DeleteAllByTokenable(ctx context.Context, tokenable Tokenable) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted int64
	for id, tok := range s.byID {
		if tok.TokenableType == tokenable.Type && tok.TokenableID == tokenable.ID {
			delete(s.byHash, tok.TokenHash)
			delete(s.byID, id)
			deleted++
		}
	}
	return deleted, nil
}

// PruneExpired removes expired tokens older than `before`, bounded by batchSize if > 0.
func (s *MemoryStore) PruneExpired(ctx context.Context, before time.Time, batchSize int) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted int64
	for id, tok := range s.byID {
		if batchSize > 0 && int(deleted) >= batchSize {
			break
		}
		if tok.ExpiresAt != nil && !tok.ExpiresAt.After(before) {
			delete(s.byHash, tok.TokenHash)
			delete(s.byID, id)
			deleted++
		}
	}
	return deleted, nil
}
