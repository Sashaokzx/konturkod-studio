package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLoginMaxFailures = 5
	DefaultLoginWindow      = 60 * time.Second
	DefaultLoginLockout     = 5 * time.Minute

	DefaultLookupMaxRequests = 20
	DefaultLookupWindow      = 60 * time.Second

	DefaultRateLimitMaxEntries = 10_000
	pruneInterval              = 256
)

type loginBucket struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

type counterBucket struct {
	count       int
	windowStart time.Time
	lastSeen    time.Time
}

// RateLimiter provides bounded-memory per-IP and per-username rate limiting
// for admin login brute-force defense and order lookup throttling.
type RateLimiter struct {
	mu sync.Mutex

	loginMaxFailures int
	loginWindow      time.Duration
	loginLockout     time.Duration

	lookupMaxRequests int
	lookupWindow      time.Duration

	maxEntries int
	ops        int
	now        func() time.Time

	loginBuckets  map[string]*loginBucket
	lookupBuckets map[string]*counterBucket
}

// NewRateLimiter constructs a RateLimiter with SPEC defaults.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		loginMaxFailures:  DefaultLoginMaxFailures,
		loginWindow:       DefaultLoginWindow,
		loginLockout:      DefaultLoginLockout,
		lookupMaxRequests: DefaultLookupMaxRequests,
		lookupWindow:      DefaultLookupWindow,
		maxEntries:        DefaultRateLimitMaxEntries,
		now:               time.Now,
		loginBuckets:      make(map[string]*loginBucket),
		lookupBuckets:     make(map[string]*counterBucket),
	}
}

// ClientIP extracts the remote client IP strictly from r.RemoteAddr.
// It NEVER trusts spoofable proxy headers such as X-Forwarded-For or X-Real-IP.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return ""
	}

	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}

	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func normalizeUsernameKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// CheckLogin reports whether a login attempt from ip for username is currently allowed.
// If locked out, allowed is false and retryAfter reports the remaining lockout duration.
func (rl *RateLimiter) CheckLogin(ip, username string) (allowed bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.maybePruneLocked(now)

	var maxRetry time.Duration
	for _, key := range loginKeys(ip, username) {
		b, ok := rl.loginBuckets[key]
		if !ok {
			continue
		}
		if b.lockedUntil.After(now) {
			rem := b.lockedUntil.Sub(now)
			if rem > maxRetry {
				maxRetry = rem
			}
			b.lastSeen = now
		} else if now.Sub(b.windowStart) >= rl.loginWindow {
			delete(rl.loginBuckets, key)
		}
	}

	if maxRetry > 0 {
		return false, maxRetry
	}
	return true, 0
}

// RecordLoginFailure increments failure counters for both ip and username.
// Once failures reach loginMaxFailures within loginWindow, a 5-minute lockout begins.
func (rl *RateLimiter) RecordLoginFailure(ip, username string) (locked bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.maybePruneLocked(now)

	var maxRetry time.Duration
	for _, key := range loginKeys(ip, username) {
		b, ok := rl.loginBuckets[key]
		if !ok {
			rl.ensureLoginCapacityLocked(now)
			b = &loginBucket{
				windowStart: now,
				lastSeen:    now,
			}
			rl.loginBuckets[key] = b
		}

		b.lastSeen = now
		if b.lockedUntil.After(now) {
			rem := b.lockedUntil.Sub(now)
			if rem > maxRetry {
				maxRetry = rem
			}
			continue
		}

		if now.Sub(b.windowStart) >= rl.loginWindow {
			b.failures = 0
			b.windowStart = now
			b.lockedUntil = time.Time{}
		}

		b.failures++
		if b.failures >= rl.loginMaxFailures {
			b.lockedUntil = now.Add(rl.loginLockout)
			if rl.loginLockout > maxRetry {
				maxRetry = rl.loginLockout
			}
		}
	}

	return maxRetry > 0, maxRetry
}

// ResetLogin clears failure tracking for ip and username after successful authentication.
func (rl *RateLimiter) ResetLogin(ip, username string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	for _, key := range loginKeys(ip, username) {
		delete(rl.loginBuckets, key)
	}
}

// AllowLookup enforces the per-IP order lookup rate limit (20 requests per 60s window).
func (rl *RateLimiter) AllowLookup(ip string) (allowed bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.maybePruneLocked(now)

	key := strings.TrimSpace(ip)
	if key == "" {
		key = "unknown"
	}

	b, ok := rl.lookupBuckets[key]
	if !ok {
		rl.ensureLookupCapacityLocked(now)
		rl.lookupBuckets[key] = &counterBucket{
			count:       1,
			windowStart: now,
			lastSeen:    now,
		}
		return true, 0
	}

	b.lastSeen = now
	if now.Sub(b.windowStart) >= rl.lookupWindow {
		b.count = 1
		b.windowStart = now
		return true, 0
	}

	if b.count >= rl.lookupMaxRequests {
		rem := b.windowStart.Add(rl.lookupWindow).Sub(now)
		if rem <= 0 {
			rem = time.Second
		}
		return false, rem
	}

	b.count++
	return true, 0
}

func loginKeys(ip, username string) []string {
	keys := make([]string, 0, 2)
	if trimmedIP := strings.TrimSpace(ip); trimmedIP != "" {
		keys = append(keys, "ip:"+trimmedIP)
	}
	if normUser := normalizeUsernameKey(username); normUser != "" {
		keys = append(keys, "user:"+normUser)
	}
	return keys
}

func (rl *RateLimiter) maybePruneLocked(now time.Time) {
	rl.ops++
	if rl.ops%pruneInterval != 0 {
		return
	}
	rl.pruneExpiredLoginLocked(now)
	rl.pruneExpiredLookupLocked(now)
}

func (rl *RateLimiter) pruneExpiredLoginLocked(now time.Time) {
	for k, b := range rl.loginBuckets {
		if b.lockedUntil.IsZero() {
			if now.Sub(b.windowStart) >= rl.loginWindow {
				delete(rl.loginBuckets, k)
			}
		} else if !b.lockedUntil.After(now) {
			delete(rl.loginBuckets, k)
		}
	}
}

func (rl *RateLimiter) pruneExpiredLookupLocked(now time.Time) {
	for k, b := range rl.lookupBuckets {
		if now.Sub(b.windowStart) >= rl.lookupWindow {
			delete(rl.lookupBuckets, k)
		}
	}
}

func (rl *RateLimiter) ensureLoginCapacityLocked(now time.Time) {
	if len(rl.loginBuckets) < rl.maxEntries {
		return
	}
	rl.pruneExpiredLoginLocked(now)
	for len(rl.loginBuckets) >= rl.maxEntries {
		// Never evict actively locked buckets if any unlocked bucket can be evicted instead.
		var oldestUnlockedKey string
		var oldestUnlockedTime time.Time
		var oldestAnyKey string
		var oldestAnyTime time.Time
		for k, b := range rl.loginBuckets {
			if oldestAnyKey == "" || b.lastSeen.Before(oldestAnyTime) {
				oldestAnyKey = k
				oldestAnyTime = b.lastSeen
			}
			if !b.lockedUntil.After(now) {
				if oldestUnlockedKey == "" || b.lastSeen.Before(oldestUnlockedTime) {
					oldestUnlockedKey = k
					oldestUnlockedTime = b.lastSeen
				}
			}
		}
		evictKey := oldestUnlockedKey
		if evictKey == "" {
			evictKey = oldestAnyKey
		}
		if evictKey == "" {
			break
		}
		delete(rl.loginBuckets, evictKey)
	}
}

func (rl *RateLimiter) ensureLookupCapacityLocked(now time.Time) {
	if len(rl.lookupBuckets) < rl.maxEntries {
		return
	}
	rl.pruneExpiredLookupLocked(now)
	for len(rl.lookupBuckets) >= rl.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, b := range rl.lookupBuckets {
			if first || b.lastSeen.Before(oldestTime) {
				first = false
				oldestKey = k
				oldestTime = b.lastSeen
			}
		}
		if oldestKey == "" {
			break
		}
		delete(rl.lookupBuckets, oldestKey)
	}
}
