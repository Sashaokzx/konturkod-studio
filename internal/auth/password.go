package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	pbkdf2Algorithm = "pbkdf2-sha256"
	pbkdf2SaltLen   = 16
	pbkdf2KeyLen    = 32
	minPBKDF2Iters  = 10_000
	maxPBKDF2Iters  = 5_000_000
)

var (
	ErrInvalidPasswordHash = errors.New("invalid password hash format")
	ErrWeakPassword        = errors.New("password must not be empty")
	ErrInvalidIterations   = errors.New("invalid pbkdf2 iteration count")
)

type parsedPBKDF2Hash struct {
	iters int
	salt  []byte
	hash  []byte
}

// HashPassword hashes password with PBKDF2-HMAC-SHA256 using a 16-byte CSPRNG salt
// and returns a PHC-formatted string:
// $pbkdf2-sha256$i=<iters>$<base64_raw_salt>$<base64_raw_hash>
func HashPassword(password string, iters int) (string, error) {
	if password == "" {
		return "", ErrWeakPassword
	}
	if iters < minPBKDF2Iters || iters > maxPBKDF2Iters {
		return "", fmt.Errorf("%w: must be between %d and %d", ErrInvalidIterations, minPBKDF2Iters, maxPBKDF2Iters)
	}

	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	dk, err := pbkdf2.Key(sha256.New, password, salt, iters, pbkdf2KeyLen)
	if err != nil {
		return "", fmt.Errorf("derive key: %w", err)
	}

	return formatPHCPBKDF2(iters, salt, dk), nil
}

func formatPHCPBKDF2(iters int, salt, hash []byte) string {
	saltEnc := base64.RawStdEncoding.EncodeToString(salt)
	hashEnc := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$%s$i=%d$%s$%s", pbkdf2Algorithm, iters, saltEnc, hashEnc)
}

func parsePHCPBKDF2(encoded string) (parsedPBKDF2Hash, error) {
	// Expected: $pbkdf2-sha256$i=<iters>$<base64_raw_salt>$<base64_raw_hash>
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != pbkdf2Algorithm {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}
	if !strings.HasPrefix(parts[2], "i=") {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}
	iters, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iters < minPBKDF2Iters || iters > maxPBKDF2Iters {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}
	if parts[3] == "" || parts[4] == "" {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 || len(salt) > 128 {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(hash) != pbkdf2KeyLen {
		return parsedPBKDF2Hash{}, ErrInvalidPasswordHash
	}

	return parsedPBKDF2Hash{
		iters: iters,
		salt:  salt,
		hash:  hash,
	}, nil
}

// VerifyPassword verifies password against a PHC-formatted PBKDF2-SHA256 hash
// using constant-time digest comparison.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parsed, err := parsePHCPBKDF2(encodedHash)
	if err != nil {
		return false, err
	}

	dk, err := pbkdf2.Key(sha256.New, password, parsed.salt, parsed.iters, pbkdf2KeyLen)
	if err != nil {
		return false, fmt.Errorf("derive key: %w", err)
	}

	match := subtle.ConstantTimeCompare(dk, parsed.hash) == 1
	return match, nil
}

func constantTimeEqualString(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// generateDummyHash creates a precomputed PBKDF2-SHA256 hash with the given iteration count
// so authentication for unknown usernames performs identical KDF work.
func generateDummyHash(iters int) (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate dummy secret: %w", err)
	}
	return HashPassword(base64.RawURLEncoding.EncodeToString(secret), iters)
}
