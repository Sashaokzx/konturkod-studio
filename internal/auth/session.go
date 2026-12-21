package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"roastcraft/internal/config"
)

const (
	AdminCookieName = "rc_admin_sid"
	CartCookieName  = "rc_cart_sid"

	SessionTokenBytes = 32
	AdminAbsoluteTTL  = 8 * time.Hour
	AdminIdleTTL      = 2 * time.Hour
	CartCookieMaxAge  = 7 * 24 * time.Hour

	maxActiveAdminSessions = 16
	maxConcurrentLogins    = 4
)

var (
	sessionTokenEncodedLen = base64.RawURLEncoding.EncodedLen(SessionTokenBytes)

	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many requests")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrInvalidToken       = errors.New("invalid session token")
)

// AdminSession represents an authenticated server-side admin session.
type AdminSession struct {
	IDHash        string
	Username      string
	ClientIP      string
	UserAgentHash string
	CreatedAt     time.Time
	LastSeen      time.Time
	ExpiresAt     time.Time
}

// GenerateToken generates a 32-byte CSPRNG opaque token encoded with base64.RawURLEncoding.
func GenerateToken() (string, error) {
	buf := make([]byte, SessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// IsValidSessionToken checks that token is non-empty, exact expected length,
// and strictly decodes via base64.RawURLEncoding to 32 bytes.
func IsValidSessionToken(token string) bool {
	if len(token) != sessionTokenEncodedLen {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(decoded) == SessionTokenBytes
}

// HashToken computes the lowercase SHA-256 hex digest of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// HashCartToken validates a cart session token and returns its SHA-256 hex CartID.
// Malformed, empty, or oversized tokens return "".
func HashCartToken(token string) string {
	if !IsValidSessionToken(token) {
		return ""
	}
	return HashToken(token)
}

// SessionManager stores admin sessions in memory keyed exclusively by sha256(token).
type SessionManager struct {
	mu           sync.Mutex
	sessions     map[string]*AdminSession
	absoluteTTL  time.Duration
	idleTTL      time.Duration
	cookieSecure bool
	maxSessions  int
	now          func() time.Time
}

// NewSessionManager constructs a thread-safe SessionManager with SPEC TTLs.
func NewSessionManager(cookieSecure bool) *SessionManager {
	return &SessionManager{
		sessions:     make(map[string]*AdminSession),
		absoluteTTL:  AdminAbsoluteTTL,
		idleTTL:      AdminIdleTTL,
		cookieSecure: cookieSecure,
		maxSessions:  maxActiveAdminSessions,
		now:          time.Now,
	}
}

// Create mints a new 32-byte CSPRNG session token, stores its SHA-256 digest,
// and returns the raw token (for the HttpOnly cookie) and a copy of the session.
func (m *SessionManager) Create(username string) (string, *AdminSession, error) {
	return m.CreateWithMeta(username, "", "")
}

// CreateWithMeta mints a new session recording client IP and hashed User-Agent.
func (m *SessionManager) CreateWithMeta(username, clientIP, userAgent string) (string, *AdminSession, error) {
	rawToken, err := GenerateToken()
	if err != nil {
		return "", nil, err
	}
	idHash := HashToken(rawToken)
	uaHash := ""
	if userAgent != "" {
		uaHash = HashToken(userAgent)[:16]
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	m.pruneExpiredLocked(now)
	for len(m.sessions) >= m.maxSessions {
		m.evictOldestLocked()
	}

	sess := &AdminSession{
		IDHash:        idHash,
		Username:      username,
		ClientIP:      clientIP,
		UserAgentHash: uaHash,
		CreatedAt:     now,
		LastSeen:      now,
		ExpiresAt:     now.Add(m.absoluteTTL),
	}
	m.sessions[idHash] = sess

	return rawToken, cloneAdminSession(sess), nil
}

// RevokeAll terminates every active admin session and returns the count cleared.
func (m *SessionManager) RevokeAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.sessions)
	clear(m.sessions)
	return n
}

// ActiveCount returns the count of non-expired admin sessions.
func (m *SessionManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.now())
	return len(m.sessions)
}

// Validate checks a raw admin session token, enforces absolute and idle TTLs,
// updates LastSeen on valid active sessions, and evicts expired sessions.
func (m *SessionManager) Validate(rawToken string) (*AdminSession, bool) {
	if !IsValidSessionToken(rawToken) {
		return nil, false
	}
	idHash := HashToken(rawToken)

	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessions[idHash]
	if !ok {
		return nil, false
	}

	now := m.now()
	if !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeen) >= m.idleTTL {
		delete(m.sessions, idHash)
		return nil, false
	}

	sess.LastSeen = now
	return cloneAdminSession(sess), true
}

// Delete removes the session matching rawToken if valid.
func (m *SessionManager) Delete(rawToken string) {
	if !IsValidSessionToken(rawToken) {
		return
	}
	idHash := HashToken(rawToken)

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, idHash)
}

// SetAdminCookie writes the HttpOnly rc_admin_sid cookie.
func (m *SessionManager) SetAdminCookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     AdminCookieName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   int(m.absoluteTTL.Seconds()),
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearAdminCookie expires the rc_admin_sid cookie immediately.
func (m *SessionManager) ClearAdminCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     AdminCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *SessionManager) pruneExpiredLocked(now time.Time) {
	for idHash, sess := range m.sessions {
		if !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeen) >= m.idleTTL {
			delete(m.sessions, idHash)
		}
	}
}

func (m *SessionManager) evictOldestLocked() {
	var oldestKey string
	var oldestSeen time.Time
	first := true
	for k, s := range m.sessions {
		if first || s.LastSeen.Before(oldestSeen) {
			first = false
			oldestKey = k
			oldestSeen = s.LastSeen
		}
	}
	if oldestKey != "" {
		delete(m.sessions, oldestKey)
	}
}

func cloneAdminSession(s *AdminSession) *AdminSession {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

// Service is the cohesive authentication, session, CSRF, TOTP, and rate-limiting facade for httpapi.
type Service struct {
	cfg           config.Config
	adminUser     string
	adminPassHash string
	dummyPassHash string
	totp          *TOTPVerifier
	loginSem      chan struct{}
	sessions      *SessionManager
	csrf          *CSRFManager
	limiter       *RateLimiter
}

// NewService initializes authentication state from cfg, hashing any bootstrap admin password
// immediately so plaintext passwords are not retained in Service.
func NewService(cfg config.Config) (*Service, error) {
	if cfg.AdminUser == "" {
		return nil, errors.New("admin user is required")
	}

	var adminHash string
	var iters int
	if cfg.AdminPasswordHash != "" {
		parsed, err := parsePHCPBKDF2(cfg.AdminPasswordHash)
		if err != nil {
			return nil, fmt.Errorf("invalid ROASTCRAFT_ADMIN_PASSWORD_HASH: %w", err)
		}
		if cfg.IsProduction() && parsed.iters < config.MinProdPBKDF2Iters {
			return nil, fmt.Errorf("ROASTCRAFT_ADMIN_PASSWORD_HASH iterations must be >= %d in production", config.MinProdPBKDF2Iters)
		}
		adminHash = cfg.AdminPasswordHash
		iters = parsed.iters
	} else {
		if cfg.AdminPassword == "" {
			return nil, errors.New("admin password or password hash is required")
		}
		if cfg.IsProduction() && cfg.PBKDF2Iters < config.MinProdPBKDF2Iters {
			return nil, fmt.Errorf("pbkdf2 iterations must be >= %d in production", config.MinProdPBKDF2Iters)
		}
		if cfg.PBKDF2Iters < minPBKDF2Iters {
			return nil, fmt.Errorf("pbkdf2 iterations must be >= %d", minPBKDF2Iters)
		}
		hashed, err := HashPassword(cfg.AdminPassword, cfg.PBKDF2Iters)
		if err != nil {
			return nil, fmt.Errorf("hash bootstrap admin password: %w", err)
		}
		adminHash = hashed
		iters = cfg.PBKDF2Iters
	}

	dummyHash, err := generateDummyHash(iters)
	if err != nil {
		return nil, fmt.Errorf("precompute dummy password hash: %w", err)
	}

	csrfMgr, err := NewCSRFManager(cfg.SessionSecret, cfg.CookieSecure)
	if err != nil {
		return nil, fmt.Errorf("init csrf manager: %w", err)
	}

	var totpVerifier *TOTPVerifier
	if cfg.AdminTOTPSecret != "" {
		totpVerifier, err = NewTOTPVerifier(cfg.AdminTOTPSecret)
		if err != nil {
			return nil, fmt.Errorf("init admin TOTP: %w", err)
		}
	}

	return &Service{
		cfg: config.Config{
			Env:          cfg.Env,
			Addr:         cfg.Addr,
			DataFile:     cfg.DataFile,
			AdminUser:    cfg.AdminUser,
			AdminPath:    cfg.AdminPath,
			CookieSecure: cfg.CookieSecure,
			PBKDF2Iters:  iters,
		},
		adminUser:     cfg.AdminUser,
		adminPassHash: adminHash,
		dummyPassHash: dummyHash,
		totp:          totpVerifier,
		loginSem:      make(chan struct{}, maxConcurrentLogins),
		sessions:      NewSessionManager(cfg.CookieSecure),
		csrf:          csrfMgr,
		limiter:       NewRateLimiter(),
	}, nil
}

// AuthenticateAdmin verifies username and password in constant time.
// It always executes full PBKDF2 verification (using a precomputed dummy hash when
// username does not match) to prevent username-enumeration timing oracles.
func (s *Service) AuthenticateAdmin(username, password string) bool {
	userMatch := constantTimeEqualString(username, s.adminUser)

	targetHash := s.dummyPassHash
	if userMatch {
		targetHash = s.adminPassHash
	}

	passMatch, err := VerifyPassword(password, targetHash)
	if err != nil {
		return false
	}
	return userMatch && passMatch
}

// TOTPEnabled reports whether 2FA TOTP verification is active for admin login.
func (s *Service) TOTPEnabled() bool {
	return s.totp != nil
}

// ActiveAdminSessions returns the number of currently active admin sessions.
func (s *Service) ActiveAdminSessions() int {
	return s.sessions.ActiveCount()
}

// LoginAdmin enforces brute-force rate limiting, verifies credentials, mints a brand-new
// rc_admin_sid session (session fixation defense), and rotates rc_csrf bound to ScopeAdmin.
func (s *Service) LoginAdmin(w http.ResponseWriter, r *http.Request, username, password string) (csrfToken string, retryAfter time.Duration, err error) {
	return s.LoginAdminWithTOTP(w, r, username, password, "")
}

// LoginAdminWithTOTP performs rate-limited, PBKDF2-concurrency-guarded admin authentication
// with optional RFC 6238 TOTP 2FA verification.
func (s *Service) LoginAdminWithTOTP(w http.ResponseWriter, r *http.Request, username, password, totpCode string) (csrfToken string, retryAfter time.Duration, err error) {
	ip := ClientIP(r)
	if allowed, retry := s.limiter.CheckLogin(ip, username); !allowed {
		return "", retry, ErrRateLimited
	}

	// Guard PBKDF2 CPU exhaustion from concurrent brute-force bursts.
	select {
	case s.loginSem <- struct{}{}:
		defer func() { <-s.loginSem }()
	default:
		return "", 5 * time.Second, ErrRateLimited
	}

	// Re-check lockout after acquiring the PBKDF2 slot to prevent TOCTOU races.
	if allowed, retry := s.limiter.CheckLogin(ip, username); !allowed {
		return "", retry, ErrRateLimited
	}

	if !s.AuthenticateAdmin(username, password) {
		s.limiter.RecordLoginFailure(ip, username)
		return "", 0, ErrInvalidCredentials
	}
	if s.totp != nil && !s.totp.Verify(totpCode, time.Now()) {
		s.limiter.RecordLoginFailure(ip, username)
		return "", 0, ErrInvalidCredentials
	}

	s.limiter.ResetLogin(ip, username)

	// Invalidate any prior admin session cookie presented during login to prevent stale session reuse.
	if oldToken, ok := s.AdminTokenFromRequest(r); ok {
		s.sessions.Delete(oldToken)
	}

	ua := ""
	if r != nil {
		ua = r.UserAgent()
	}
	newAdminToken, _, err := s.sessions.CreateWithMeta(s.adminUser, ip, ua)
	if err != nil {
		return "", 0, err
	}

	newCSRF, err := s.csrf.GenerateToken(ScopeAdmin, newAdminToken)
	if err != nil {
		s.sessions.Delete(newAdminToken)
		return "", 0, err
	}

	s.sessions.SetAdminCookie(w, newAdminToken)
	s.csrf.SetCookie(w, newCSRF)

	return newCSRF, 0, nil
}

// LogoutAllAdmin revokes every active admin session across all devices and clears cookies.
func (s *Service) LogoutAllAdmin(w http.ResponseWriter, _ *http.Request) int {
	revoked := s.sessions.RevokeAll()
	s.sessions.ClearAdminCookie(w)
	s.csrf.ClearCookie(w)
	return revoked
}

// LogoutAdmin deletes the server-side admin session and clears rc_admin_sid and rc_csrf cookies.
func (s *Service) LogoutAdmin(w http.ResponseWriter, r *http.Request) {
	if token, ok := s.AdminTokenFromRequest(r); ok {
		s.sessions.Delete(token)
	}
	s.sessions.ClearAdminCookie(w)
	s.csrf.ClearCookie(w)
}

// AuthenticateAdminRequest validates the rc_admin_sid cookie and updates session LastSeen.
func (s *Service) AuthenticateAdminRequest(r *http.Request) (*AdminSession, bool) {
	token, ok := s.AdminTokenFromRequest(r)
	if !ok {
		return nil, false
	}
	return s.sessions.Validate(token)
}

// AdminTokenFromRequest extracts a structurally valid rc_admin_sid token from r.
func (s *Service) AdminTokenFromRequest(r *http.Request) (string, bool) {
	return readSessionCookie(r, AdminCookieName)
}

// CartTokenFromRequest extracts a structurally valid rc_cart_sid token from r.
func (s *Service) CartTokenFromRequest(r *http.Request) (string, bool) {
	return readSessionCookie(r, CartCookieName)
}

func readSessionCookie(r *http.Request, name string) (string, bool) {
	if r == nil {
		return "", false
	}
	c, err := r.Cookie(name)
	if err != nil || !IsValidSessionToken(c.Value) {
		return "", false
	}
	return c.Value, true
}

// EnsureCartSession reads a valid rc_cart_sid cookie or mints and sets a new one.
// Empty, malformed, or oversized tokens are rejected and replaced with a fresh session.
func (s *Service) EnsureCartSession(w http.ResponseWriter, r *http.Request) (cartToken string, cartID string, created bool, err error) {
	if existing, ok := s.CartTokenFromRequest(r); ok {
		return existing, HashCartToken(existing), false, nil
	}

	newToken, err := GenerateToken()
	if err != nil {
		return "", "", false, err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CartCookieName,
		Value:    newToken,
		Path:     "/",
		MaxAge:   int(CartCookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})

	return newToken, HashCartToken(newToken), true, nil
}

// EnsureCSRFToken reuses a valid non-expiring rc_csrf cookie for (scope, sessionToken)
// or mints a fresh token and sets the rc_csrf cookie.
func (s *Service) EnsureCSRFToken(w http.ResponseWriter, r *http.Request, scope Scope, sessionToken string) (string, error) {
	if !scope.valid() || !IsValidSessionToken(sessionToken) {
		return "", ErrCSRFFailed
	}

	if r != nil {
		if c, err := r.Cookie(CSRFCookieName); err == nil {
			if s.csrf.shouldReuseToken(c.Value, scope, sessionToken) {
				return c.Value, nil
			}
		}
	}

	token, err := s.csrf.GenerateToken(scope, sessionToken)
	if err != nil {
		return "", err
	}
	s.csrf.SetCookie(w, token)
	return token, nil
}

// VerifyCSRF enforces Origin/Referer validation and strict scope-bound HMAC CSRF token verification.
func (s *Service) VerifyCSRF(r *http.Request, scope Scope, sessionToken string) error {
	if err := ValidateRequestOrigin(r); err != nil {
		return err
	}
	if r == nil {
		return ErrCSRFFailed
	}
	token := r.Header.Get(CSRFHeaderName)
	return s.csrf.VerifyToken(token, scope, sessionToken)
}

// CheckOrderLookupRateLimit applies the per-IP rate limit (20 req/min) to order lookup.
func (s *Service) CheckOrderLookupRateLimit(r *http.Request) (allowed bool, retryAfter time.Duration) {
	return s.limiter.AllowLookup(ClientIP(r))
}
