package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Scope string

const (
	ScopeCart  Scope = "cart"
	ScopeAdmin Scope = "admin"

	CSRFCookieName = "rc_csrf"
	CSRFHeaderName = "X-CSRF-Token"

	CSRFMaxAge           = 8 * time.Hour
	CSRFRefreshThreshold = 1 * time.Hour
	CSRFMaxFutureSkew    = 2 * time.Minute
	csrfNonceBytes       = 16
	csrfMaxTokenLen      = 256
)

var (
	ErrCSRFFailed     = errors.New("csrf validation failed")
	ErrOriginMismatch = errors.New("request origin mismatch")
)

func (s Scope) valid() bool {
	return s == ScopeCart || s == ScopeAdmin
}

// CSRFManager generates and verifies HMAC-SHA256 CSRF tokens strictly bound
// to an explicit scope and server-issued session token.
type CSRFManager struct {
	hmacKey      []byte
	cookieSecure bool
	now          func() time.Time
}

// NewCSRFManager constructs a CSRFManager using a domain-separated HMAC key derived from secret.
func NewCSRFManager(secret []byte, cookieSecure bool) (*CSRFManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("session secret must be at least 32 bytes")
	}
	h := sha256.New()
	h.Write([]byte("roastcraft:csrf-key:v1:"))
	h.Write(secret)
	key := h.Sum(nil)

	return &CSRFManager{
		hmacKey:      key,
		cookieSecure: cookieSecure,
		now:          time.Now,
	}, nil
}

// GenerateToken mints a new CSRF token bound to (scope, sha256(sessionToken), timestamp, nonce16).
func (m *CSRFManager) GenerateToken(scope Scope, sessionToken string) (string, error) {
	if !scope.valid() || !IsValidSessionToken(sessionToken) {
		return "", ErrCSRFFailed
	}

	nonce := make([]byte, csrfNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate csrf nonce: %w", err)
	}

	tsStr := strconv.FormatInt(m.now().Unix(), 10)
	nonceStr := base64.RawURLEncoding.EncodeToString(nonce)
	mac := m.computeMAC(scope, HashToken(sessionToken), tsStr, nonceStr)
	macStr := base64.RawURLEncoding.EncodeToString(mac)

	return tsStr + "." + nonceStr + "." + macStr, nil
}

// VerifyToken verifies a CSRF token in constant time against scope, sessionToken, and TTL.
func (m *CSRFManager) VerifyToken(token string, scope Scope, sessionToken string) error {
	_, err := m.parseAndVerify(token, scope, sessionToken)
	return err
}

func (m *CSRFManager) parseAndVerify(token string, scope Scope, sessionToken string) (time.Time, error) {
	if !scope.valid() || !IsValidSessionToken(sessionToken) {
		return time.Time{}, ErrCSRFFailed
	}
	if token == "" || len(token) > csrfMaxTokenLen {
		return time.Time{}, ErrCSRFFailed
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, ErrCSRFFailed
	}
	tsStr, nonceStr, macStr := parts[0], parts[1], parts[2]
	if tsStr == "" || nonceStr == "" || macStr == "" {
		return time.Time{}, ErrCSRFFailed
	}

	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsUnix <= 0 {
		return time.Time{}, ErrCSRFFailed
	}

	nonce, err := base64.RawURLEncoding.Strict().DecodeString(nonceStr)
	if err != nil || len(nonce) != csrfNonceBytes {
		return time.Time{}, ErrCSRFFailed
	}

	gotMAC, err := base64.RawURLEncoding.Strict().DecodeString(macStr)
	if err != nil || len(gotMAC) != sha256.Size {
		return time.Time{}, ErrCSRFFailed
	}

	expectedMAC := m.computeMAC(scope, HashToken(sessionToken), tsStr, nonceStr)
	if !hmac.Equal(gotMAC, expectedMAC) {
		return time.Time{}, ErrCSRFFailed
	}

	issuedAt := time.Unix(tsUnix, 0)
	now := m.now()
	if issuedAt.After(now.Add(CSRFMaxFutureSkew)) {
		return time.Time{}, ErrCSRFFailed
	}
	if now.Sub(issuedAt) > CSRFMaxAge {
		return time.Time{}, ErrCSRFFailed
	}

	return issuedAt, nil
}

// shouldReuseToken checks if an existing rc_csrf cookie token is valid for (scope, sessionToken)
// and still has sufficient remaining lifetime.
func (m *CSRFManager) shouldReuseToken(token string, scope Scope, sessionToken string) bool {
	issuedAt, err := m.parseAndVerify(token, scope, sessionToken)
	if err != nil {
		return false
	}
	remaining := CSRFMaxAge - m.now().Sub(issuedAt)
	return remaining > CSRFRefreshThreshold
}

func (m *CSRFManager) computeMAC(scope Scope, sessionHashHex, tsStr, nonceStr string) []byte {
	mac := hmac.New(sha256.New, m.hmacKey)
	mac.Write([]byte("roastcraft:csrf:v1\x00"))
	mac.Write([]byte(scope))
	mac.Write([]byte("\x00"))
	mac.Write([]byte(sessionHashHex))
	mac.Write([]byte("\x00"))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("\x00"))
	mac.Write([]byte(nonceStr))
	return mac.Sum(nil)
}

// SetCookie writes the non-HttpOnly rc_csrf cookie for browser JS double-submit usage.
func (m *CSRFManager) SetCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(CSRFMaxAge.Seconds()),
		HttpOnly: false,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the rc_csrf cookie.
func (m *CSRFManager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ValidateRequestOrigin enforces strict Origin / Referer host matching on unsafe requests.
// It explicitly rejects Origin: null (case-insensitive) and cross-origin Origin or Referer headers.
func ValidateRequestOrigin(r *http.Request) error {
	if r == nil || strings.TrimSpace(r.Host) == "" {
		return ErrOriginMismatch
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); strings.EqualFold(sfs, "cross-site") {
		return ErrOriginMismatch
	}

	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return ErrOriginMismatch
	}
	if len(origins) == 1 {
		rawOrigin := strings.TrimSpace(origins[0])
		if rawOrigin == "" || strings.EqualFold(rawOrigin, "null") {
			return ErrOriginMismatch
		}
		u, err := url.Parse(rawOrigin)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return ErrOriginMismatch
		}
		if u.Path != "" && u.Path != "/" {
			return ErrOriginMismatch
		}
		if !originMatchesRequestHost(u, r.Host) {
			return ErrOriginMismatch
		}
		return nil
	}

	referers := r.Header.Values("Referer")
	if len(referers) > 1 {
		return ErrOriginMismatch
	}
	if len(referers) == 1 {
		rawRef := strings.TrimSpace(referers[0])
		if rawRef == "" || strings.EqualFold(rawRef, "null") {
			return ErrOriginMismatch
		}
		u, err := url.Parse(rawRef)
		if err != nil || u.User != nil {
			return ErrOriginMismatch
		}
		if !originMatchesRequestHost(u, r.Host) {
			return ErrOriginMismatch
		}
		return nil
	}

	return nil
}

func originMatchesRequestHost(u *url.URL, reqHost string) bool {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}

	uHost, uPort, ok := splitHostOptionalPort(u.Host)
	if !ok {
		return false
	}
	rHost, rPort, ok := splitHostOptionalPort(reqHost)
	if !ok {
		return false
	}

	if !strings.EqualFold(uHost, rHost) {
		return false
	}

	if uPort == "" {
		uPort = defaultPortForScheme(scheme)
	}
	if rPort != "" {
		return uPort == rPort
	}
	return uPort == defaultPortForScheme(scheme)
}

func defaultPortForScheme(scheme string) string {
	switch scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func splitHostOptionalPort(raw string) (host, port string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/@\\") {
		return "", "", false
	}

	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			inner := raw[1 : len(raw)-1]
			if net.ParseIP(inner) == nil {
				return "", "", false
			}
			return inner, "", true
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil || h == "" || !isValidPort(p) || net.ParseIP(h) == nil {
			return "", "", false
		}
		return h, p, true
	}

	if strings.Contains(raw, ":") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil || h == "" || !isValidPort(p) {
			return "", "", false
		}
		return h, p, true
	}

	return raw, "", true
}

func isValidPort(p string) bool {
	if p == "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}
