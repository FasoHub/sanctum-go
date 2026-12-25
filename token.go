package sanctum

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

const (
	// defaultSecretChars matches Laravel Sanctum's 40-character base62 secret (~238 bits of entropy).
	defaultSecretChars = 40
	base62Alphabet     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// ParsedToken holds the components extracted from a bearer token string.
// When HasID is true, ID can be used for an O(log N) primary-key lookup before
// constant-time SHA-256 comparison of Secret.
type ParsedToken struct {
	HasID  bool
	ID     int64
	Secret string
}

// GenerateSecret produces a cryptographically random base62 string of length n.
// Uses rejection sampling over crypto/rand to avoid modulo bias.
func GenerateSecret(n int) (string, error) {
	if n < 32 {
		return "", fmt.Errorf("%w: secret length must be at least 32 characters", ErrInvalidInput)
	}
	const alphabetLen = byte(len(base62Alphabet))
	// Largest multiple of 62 <= 255 is 248 (62 * 4).
	const maxUnbiased = 248

	out := make([]byte, n)
	buf := make([]byte, n*2)
	written := 0

	for written < n {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("sanctum: generate random bytes: %w", err)
		}
		for _, b := range buf {
			if b >= maxUnbiased {
				continue
			}
			out[written] = base62Alphabet[b%alphabetLen]
			written++
			if written == n {
				break
			}
		}
	}
	return string(out), nil
}

// FormatPlainTextToken formats the final token string as "<id>|<secret>".
func FormatPlainTextToken(id int64, secret string) string {
	return strconv.FormatInt(id, 10) + "|" + secret
}

// HashToken returns the lowercase 64-character SHA-256 hex digest of a raw secret.
func HashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// VerifyTokenHash compares a plaintext secret against a stored SHA-256 hex digest
// using constant-time comparison to prevent timing side channels.
func VerifyTokenHash(secret, expectedHexHash string) bool {
	if secret == "" || len(expectedHexHash) != sha256.Size*2 {
		return false
	}
	computed := HashToken(secret)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedHexHash)) == 1
}

// ParsePlainTextToken parses either "<id>|<secret>" or a raw "<secret>" token.
// Rejects empty tokens, whitespace, malformed IDs, or multiple "|" separators.
func ParsePlainTextToken(raw string) (ParsedToken, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return ParsedToken{}, ErrInvalidToken
	}

	if !strings.Contains(raw, "|") {
		return ParsedToken{
			HasID:  false,
			Secret: raw,
		}, nil
	}

	idPart, secret, found := strings.Cut(raw, "|")
	if !found || idPart == "" || secret == "" || strings.Contains(secret, "|") {
		return ParsedToken{}, ErrInvalidToken
	}

	id, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil || id <= 0 {
		return ParsedToken{}, ErrInvalidToken
	}

	return ParsedToken{
		HasID:  true,
		ID:     id,
		Secret: secret,
	}, nil
}
