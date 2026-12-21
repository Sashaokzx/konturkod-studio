package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
)

// TOTPVerifier validates RFC 6238 6-digit TOTP codes with replay protection.
type TOTPVerifier struct {
	mu           sync.Mutex
	secret       []byte
	lastUsedStep int64
}

// NewTOTPVerifier decodes a Base32 secret (case-insensitive, spaces/hyphens ignored).
func NewTOTPVerifier(rawBase32 string) (*TOTPVerifier, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(rawBase32), " ", ""), "-", ""))
	if cleaned == "" {
		return nil, errors.New("empty TOTP secret")
	}
	dec := base32.StdEncoding.WithPadding(base32.NoPadding)
	key, err := dec.DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil || len(key) < 10 {
		return nil, errors.New("ROASTCRAFT_ADMIN_TOTP_SECRET must be a valid Base32 secret (>= 16 chars)")
	}
	return &TOTPVerifier{secret: key, lastUsedStep: -1}, nil
}

// GenerateTOTPAt computes the 6-digit RFC 6238 TOTP code for a given time (exported for tests).
func GenerateTOTPAt(secret []byte, at time.Time) string {
	step := at.UTC().Unix() / totpPeriodSeconds
	return hotp(secret, uint64(step))
}

func hotp(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

// Verify validates a 6-digit TOTP code within a +/-1 time-step window and prevents replay.
func (v *TOTPVerifier) Verify(code string, now time.Time) bool {
	if v == nil {
		return true
	}
	cleaned := strings.TrimSpace(code)
	if len(cleaned) != totpDigits {
		return false
	}
	for _, r := range cleaned {
		if r < '0' || r > '9' {
			return false
		}
	}

	curStep := now.UTC().Unix() / totpPeriodSeconds

	v.mu.Lock()
	defer v.mu.Unlock()

	for delta := int64(-1); delta <= 1; delta++ {
		step := curStep + delta
		if step < 0 || step <= v.lastUsedStep {
			continue
		}
		expected := hotp(v.secret, uint64(step))
		if subtle.ConstantTimeCompare([]byte(cleaned), []byte(expected)) == 1 {
			v.lastUsedStep = step
			return true
		}
	}
	return false
}
