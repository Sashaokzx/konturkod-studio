package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"roastcraft/internal/config"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		Env:           config.EnvDevelopment,
		Addr:          "127.0.0.1:8080",
		DataFile:      "data/store.json",
		AdminUser:     "roastadmin",
		AdminPassword: "CorrectHorseBatteryStaple!2026",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef0123456789abcdef"),
		CookieSecure:  false,
		PBKDF2Iters:   minPBKDF2Iters,
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("RoastCraft!Pass2026", minPBKDF2Iters)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$pbkdf2-sha256$i=10000$") {
		t.Fatalf("unexpected PHC format: %q", hash)
	}

	ok, err := VerifyPassword("RoastCraft!Pass2026", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password to verify, got ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, got ok=%v err=%v", ok, err)
	}

	// Tampered digest should fail verification cleanly.
	parts := strings.Split(hash, "$")
	last := parts[4]
	tamperedChar := "A"
	if strings.HasPrefix(last, "A") {
		tamperedChar = "B"
	}
	parts[4] = tamperedChar + last[1:]
	tampered := strings.Join(parts, "$")
	ok, err = VerifyPassword("RoastCraft!Pass2026", tampered)
	if err != nil || ok {
		t.Fatalf("expected tampered hash to fail, got ok=%v err=%v", ok, err)
	}

	// Invalid PHC formats & too-low iterations must be rejected.
	badHashes := []string{
		"",
		"$argon2id$v=19$m=65536,t=3,p=1$abc$def",
		"$pbkdf2-sha256$i=100$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$pbkdf2-sha256$i=10000$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$pbkdf2-sha256$i=10000$c2FsdHNhbHRzYWx0$badlen",
	}
	for _, bh := range badHashes {
		if _, err := VerifyPassword("anything", bh); err == nil {
			t.Fatalf("expected error for malformed PHC hash %q", bh)
		}
	}

	if _, err := HashPassword("", minPBKDF2Iters); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	if _, err := HashPassword("validpass123", 100); !errors.Is(err, ErrInvalidIterations) {
		t.Fatalf("expected ErrInvalidIterations, got %v", err)
	}
}

func TestAuthenticateAdminAndDummyKDFParity(t *testing.T) {
	cfg := testConfig(t)
	cfg.PBKDF2Iters = 120_000

	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	if !svc.AuthenticateAdmin(cfg.AdminUser, cfg.AdminPassword) {
		t.Fatal("expected valid admin credentials to succeed")
	}
	if svc.AuthenticateAdmin(cfg.AdminUser, "wrong-password") {
		t.Fatal("expected wrong password to fail")
	}
	if svc.AuthenticateAdmin("unknown-user", cfg.AdminPassword) {
		t.Fatal("expected unknown user to fail")
	}

	// Verify unknown-user check still executes full PBKDF2 KDF work.
	startKnown := time.Now()
	_ = svc.AuthenticateAdmin(cfg.AdminUser, "wrong-password")
	knownDur := time.Since(startKnown)

	startUnknown := time.Now()
	_ = svc.AuthenticateAdmin("nonexistent-admin", "wrong-password")
	unknownDur := time.Since(startUnknown)

	// Unknown user must not short-circuit (allow generous scheduler variance).
	if knownDur > 2*time.Millisecond && unknownDur < knownDur/3 {
		t.Fatalf("unknown user check suspiciously fast (known=%v, unknown=%v) — dummy KDF may have been skipped", knownDur, unknownDur)
	}
}

func TestNewServiceFromPrecomputedHash(t *testing.T) {
	hash, err := HashPassword("Precomputed!Pass99", minPBKDF2Iters)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	cfg := testConfig(t)
	cfg.AdminPassword = ""
	cfg.AdminPasswordHash = hash

	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	if !svc.AuthenticateAdmin(cfg.AdminUser, "Precomputed!Pass99") {
		t.Fatal("expected precomputed hash authentication to succeed")
	}

	cfg.AdminPasswordHash = "not-a-phc-hash"
	if _, err := NewService(cfg); err == nil {
		t.Fatal("expected invalid ROASTCRAFT_ADMIN_PASSWORD_HASH to fail closed")
	}

	// Production mode must reject precomputed hashes below MinProdPBKDF2Iters (600000).
	prodCfg := testConfig(t)
	prodCfg.Env = config.EnvProduction
	prodCfg.AdminPassword = ""
	prodCfg.AdminPasswordHash = hash // 10,000 iters
	prodCfg.PBKDF2Iters = config.MinProdPBKDF2Iters
	if _, err := NewService(prodCfg); err == nil {
		t.Fatal("expected production NewService to reject low-iteration AdminPasswordHash")
	}

	// Production mode accepts precomputed hash meeting MinProdPBKDF2Iters (600000).
	prodHash, err := HashPassword("ProdStrong!Pass2026", config.MinProdPBKDF2Iters)
	if err != nil {
		t.Fatalf("HashPassword prod: %v", err)
	}
	prodCfg.AdminPasswordHash = prodHash
	prodSvc, err := NewService(prodCfg)
	if err != nil {
		t.Fatalf("expected production NewService to accept >= 600000 iters hash, got %v", err)
	}
	if !prodSvc.AuthenticateAdmin(prodCfg.AdminUser, "ProdStrong!Pass2026") {
		t.Fatal("expected production admin authentication to succeed")
	}
}

func TestSessionManagerLifecycleAndTTLs(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mgr := NewSessionManager(true)
	mgr.now = func() time.Time { return now }

	rawToken, sess, err := mgr.Create("roastadmin")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if !IsValidSessionToken(rawToken) {
		t.Fatalf("expected valid 32-byte base64url token, got %q", rawToken)
	}
	if sess.IDHash != HashToken(rawToken) {
		t.Fatal("expected session IDHash to equal sha256(rawToken)")
	}
	if _, storedRaw := mgr.sessions[rawToken]; storedRaw {
		t.Fatal("session manager must never key map by raw token")
	}

	// Active access updates LastSeen before idle TTL.
	now = now.Add(90 * time.Minute)
	got, ok := mgr.Validate(rawToken)
	if !ok || got.Username != "roastadmin" {
		t.Fatalf("expected active session valid at 90m, got ok=%v", ok)
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("expected LastSeen updated to %v, got %v", now, got.LastSeen)
	}

	// Idle TTL (2h) expires session even within 8h absolute TTL.
	now = now.Add(AdminIdleTTL)
	if _, ok := mgr.Validate(rawToken); ok {
		t.Fatal("expected session to expire after 2h idle TTL")
	}
	if len(mgr.sessions) != 0 {
		t.Fatalf("expected expired session to be evicted, got %d", len(mgr.sessions))
	}

	// Absolute TTL (8h) expires session even with continuous activity every hour.
	raw2, _, err := mgr.Create("roastadmin")
	if err != nil {
		t.Fatalf("Create 2 failed: %v", err)
	}
	for i := 1; i <= 7; i++ {
		now = now.Add(1 * time.Hour)
		if _, ok := mgr.Validate(raw2); !ok {
			t.Fatalf("expected session valid at hour %d", i)
		}
	}
	now = now.Add(1 * time.Hour) // total 8h elapsed
	if _, ok := mgr.Validate(raw2); ok {
		t.Fatal("expected session to expire at 8h absolute TTL")
	}

	// Malformed / oversized tokens fail cleanly.
	if _, ok := mgr.Validate(""); ok {
		t.Fatal("empty token should fail")
	}
	if _, ok := mgr.Validate(strings.Repeat("a", 512)); ok {
		t.Fatal("oversized token should fail")
	}
}

func TestCartSessionHelpersAndCookieFlags(t *testing.T) {
	cfg := testConfig(t)
	cfg.CookieSecure = true
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	rec := httptest.NewRecorder()

	tok, cartID, created, err := svc.EnsureCartSession(rec, req)
	if err != nil {
		t.Fatalf("EnsureCartSession: %v", err)
	}
	if !created || !IsValidSessionToken(tok) || len(cartID) != 64 {
		t.Fatalf("unexpected cart session result: created=%v tok=%q cartID=%q", created, tok, cartID)
	}

	cookie := findCookie(rec.Result().Cookies(), CartCookieName)
	if cookie == nil {
		t.Fatal("missing rc_cart_sid cookie")
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("unexpected cart cookie flags: %+v", cookie)
	}

	// Reusing valid cookie returns same cartID without minting a new one.
	req2 := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	req2.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	tok2, cartID2, created2, err := svc.EnsureCartSession(rec2, req2)
	if err != nil || created2 || tok2 != tok || cartID2 != cartID {
		t.Fatalf("expected existing cart session reuse, got created=%v tok2=%q err=%v", created2, tok2, err)
	}

	// Malformed / oversized cart cookies are rejected and replaced.
	for _, bad := range []string{"", "not-valid-base64!", strings.Repeat("x", 4096)} {
		badReq := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
		badReq.AddCookie(&http.Cookie{Name: CartCookieName, Value: bad})
		badRec := httptest.NewRecorder()
		newTok, newID, wasCreated, err := svc.EnsureCartSession(badRec, badReq)
		if err != nil || !wasCreated || newTok == bad || newID == "" {
			t.Fatalf("expected bad cart cookie %q to be replaced, got created=%v err=%v", bad, wasCreated, err)
		}
		if HashCartToken(bad) != "" {
			t.Fatalf("HashCartToken should return empty string for invalid token %q", bad)
		}
	}
}

func TestCSRFScopeIsolationAndTampering(t *testing.T) {
	cfg := testConfig(t)
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	cartTok, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken cart: %v", err)
	}
	adminTok, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken admin: %v", err)
	}

	cartCSRF, err := svc.csrf.GenerateToken(ScopeCart, cartTok)
	if err != nil {
		t.Fatalf("GenerateToken ScopeCart: %v", err)
	}
	adminCSRF, err := svc.csrf.GenerateToken(ScopeAdmin, adminTok)
	if err != nil {
		t.Fatalf("GenerateToken ScopeAdmin: %v", err)
	}

	// Valid scope + matching session succeeds.
	reqCart := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/cart/items", nil)
	reqCart.Host = "127.0.0.1:8080"
	reqCart.Header.Set("Origin", "http://127.0.0.1:8080")
	reqCart.Header.Set(CSRFHeaderName, cartCSRF)
	if err := svc.VerifyCSRF(reqCart, ScopeCart, cartTok); err != nil {
		t.Fatalf("expected valid cart CSRF, got %v", err)
	}

	// Strict scope isolation: rc_cart_sid-bound CSRF MUST be rejected on ScopeAdmin.
	reqAdminSpoof := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/products", nil)
	reqAdminSpoof.Host = "127.0.0.1:8080"
	reqAdminSpoof.Header.Set("Origin", "http://127.0.0.1:8080")
	reqAdminSpoof.Header.Set(CSRFHeaderName, cartCSRF)
	if err := svc.VerifyCSRF(reqAdminSpoof, ScopeAdmin, adminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed when using cart CSRF on admin scope, got %v", err)
	}
	// Even if attacker passes cartTok with ScopeAdmin, cartCSRF was signed for ScopeCart!
	if err := svc.VerifyCSRF(reqAdminSpoof, ScopeAdmin, cartTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed when verifying cartCSRF against ScopeAdmin, got %v", err)
	}

	// Admin CSRF rejected on ScopeCart and against different admin session token.
	otherAdminTok, _ := GenerateToken()
	reqCrossSession := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/admin/products/1", nil)
	reqCrossSession.Host = "127.0.0.1:8080"
	reqCrossSession.Header.Set(CSRFHeaderName, adminCSRF)
	if err := svc.VerifyCSRF(reqCrossSession, ScopeAdmin, otherAdminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed for cross-session admin token, got %v", err)
	}
	if err := svc.VerifyCSRF(reqCrossSession, ScopeCart, adminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed for admin CSRF on ScopeCart, got %v", err)
	}

	// Tampered CSRF signature rejected.
	tampered := adminCSRF[:len(adminCSRF)-1] + "X"
	if tampered == adminCSRF {
		tampered = adminCSRF[:len(adminCSRF)-1] + "Y"
	}
	reqTampered := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/products", nil)
	reqTampered.Host = "127.0.0.1:8080"
	reqTampered.Header.Set(CSRFHeaderName, tampered)
	if err := svc.VerifyCSRF(reqTampered, ScopeAdmin, adminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed for tampered CSRF token, got %v", err)
	}

	// Expired CSRF token rejected.
	now := time.Now()
	svc.csrf.now = func() time.Time { return now }
	expCSRF, err := svc.csrf.GenerateToken(ScopeAdmin, adminTok)
	if err != nil {
		t.Fatalf("GenerateToken expired test: %v", err)
	}
	now = now.Add(CSRFMaxAge + time.Second)
	reqExp := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/products", nil)
	reqExp.Host = "127.0.0.1:8080"
	reqExp.Header.Set(CSRFHeaderName, expCSRF)
	if err := svc.VerifyCSRF(reqExp, ScopeAdmin, adminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected ErrCSRFFailed for expired CSRF token, got %v", err)
	}
}

func TestValidateRequestOrigin(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		origin  string
		referer string
		wantErr bool
	}{
		{name: "matching http origin", host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080", wantErr: false},
		{name: "matching https default port", host: "roastcraft.example", origin: "https://roastcraft.example", wantErr: false},
		{name: "matching https explicit 443", host: "roastcraft.example:443", origin: "https://roastcraft.example", wantErr: false},
		{name: "matching referer when origin absent", host: "127.0.0.1:8080", referer: "http://127.0.0.1:8080/checkout", wantErr: false},
		{name: "absent origin and referer", host: "127.0.0.1:8080", wantErr: false},
		{name: "origin null lowercase", host: "127.0.0.1:8080", origin: "null", wantErr: true},
		{name: "origin null uppercase", host: "127.0.0.1:8080", origin: "NULL", wantErr: true},
		{name: "cross origin", host: "127.0.0.1:8080", origin: "https://evil.example", wantErr: true},
		{name: "port mismatch", host: "127.0.0.1:8080", origin: "http://127.0.0.1:9090", wantErr: true},
		{name: "http origin vs https default port host", host: "roastcraft.example:443", origin: "http://roastcraft.example", wantErr: true},
		{name: "origin with path rejected", host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080/evil", wantErr: true},
		{name: "cross origin referer", host: "127.0.0.1:8080", referer: "https://evil.example/attack.html", wantErr: true},
		{name: "file scheme rejected", host: "127.0.0.1:8080", origin: "file://localhost", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/api/cart/items", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			err := ValidateRequestOrigin(req)
			if tc.wantErr && !errors.Is(err, ErrOriginMismatch) {
				t.Fatalf("expected ErrOriginMismatch, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
		})
	}
}

func TestLoginRotationLogoutAndSessionFixationDefense(t *testing.T) {
	cfg := testConfig(t)
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Pre-existing cart session and pre-login CSRF token.
	cartRec := httptest.NewRecorder()
	cartReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/admin/login", nil)
	cartTok, _, _, err := svc.EnsureCartSession(cartRec, cartReq)
	if err != nil {
		t.Fatalf("EnsureCartSession: %v", err)
	}
	preLoginCSRF, err := svc.EnsureCSRFToken(cartRec, cartReq, ScopeCart, cartTok)
	if err != nil {
		t.Fatalf("EnsureCSRFToken: %v", err)
	}

	// Simulate an existing admin session presented during login (fixation attempt).
	staleAdminTok, _, err := svc.sessions.Create(cfg.AdminUser)
	if err != nil {
		t.Fatalf("Create stale session: %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/login", nil)
	loginReq.RemoteAddr = "198.51.100.10:54321"
	loginReq.AddCookie(&http.Cookie{Name: AdminCookieName, Value: staleAdminTok})
	loginRec := httptest.NewRecorder()

	adminCSRF, retryAfter, err := svc.LoginAdmin(loginRec, loginReq, cfg.AdminUser, cfg.AdminPassword)
	if err != nil || retryAfter != 0 {
		t.Fatalf("LoginAdmin failed: err=%v retryAfter=%v", err, retryAfter)
	}
	if adminCSRF == "" || adminCSRF == preLoginCSRF {
		t.Fatal("expected LoginAdmin to rotate rc_csrf token")
	}

	cookies := loginRec.Result().Cookies()
	adminCookie := findCookie(cookies, AdminCookieName)
	csrfCookie := findCookie(cookies, CSRFCookieName)
	if adminCookie == nil || csrfCookie == nil {
		t.Fatalf("expected both rc_admin_sid and rc_csrf cookies, got %+v", cookies)
	}
	if adminCookie.Value == staleAdminTok {
		t.Fatal("session fixation: LoginAdmin must mint a brand-new rc_admin_sid")
	}
	if !adminCookie.HttpOnly || adminCookie.SameSite != http.SameSiteLaxMode || adminCookie.Path != "/" || adminCookie.MaxAge != 28800 {
		t.Fatalf("unexpected rc_admin_sid cookie attributes: %+v", adminCookie)
	}
	if csrfCookie.HttpOnly || csrfCookie.SameSite != http.SameSiteLaxMode || csrfCookie.Path != "/" || csrfCookie.Value != adminCSRF {
		t.Fatalf("unexpected rc_csrf cookie attributes: %+v", csrfCookie)
	}

	// Old session must have been invalidated.
	if _, ok := svc.sessions.Validate(staleAdminTok); ok {
		t.Fatal("expected stale admin session to be invalidated on login rotation")
	}

	// New admin session authenticates and verifies ScopeAdmin CSRF, while old cart CSRF fails.
	adminReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/products", nil)
	adminReq.Host = "127.0.0.1:8080"
	adminReq.AddCookie(adminCookie)
	if sess, ok := svc.AuthenticateAdminRequest(adminReq); !ok || sess.Username != cfg.AdminUser {
		t.Fatalf("AuthenticateAdminRequest failed: ok=%v sess=%+v", ok, sess)
	}
	adminTok, ok := svc.AdminTokenFromRequest(adminReq)
	if !ok {
		t.Fatal("AdminTokenFromRequest failed")
	}
	adminReq.Header.Set(CSRFHeaderName, adminCSRF)
	if err := svc.VerifyCSRF(adminReq, ScopeAdmin, adminTok); err != nil {
		t.Fatalf("expected rotated ScopeAdmin CSRF to pass: %v", err)
	}
	adminReq.Header.Set(CSRFHeaderName, preLoginCSRF)
	if err := svc.VerifyCSRF(adminReq, ScopeAdmin, adminTok); !errors.Is(err, ErrCSRFFailed) {
		t.Fatalf("expected pre-login ScopeCart CSRF to be rejected on ScopeAdmin, got %v", err)
	}

	// Logout invalidates session and clears rc_admin_sid.
	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/logout", nil)
	logoutReq.AddCookie(adminCookie)
	logoutRec := httptest.NewRecorder()
	svc.LogoutAdmin(logoutRec, logoutReq)

	clearedAdmin := findCookie(logoutRec.Result().Cookies(), AdminCookieName)
	if clearedAdmin == nil || clearedAdmin.MaxAge != -1 || clearedAdmin.Path != "/" {
		t.Fatalf("expected cleared rc_admin_sid with MaxAge=-1 and Path=/, got %+v", clearedAdmin)
	}
	if _, ok := svc.AuthenticateAdminRequest(adminReq); ok {
		t.Fatal("expected logged-out admin session to be rejected immediately")
	}
}

func TestRateLimiterLoginLockoutLookupAndSpoofingDefense(t *testing.T) {
	cfg := testConfig(t)
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	svc.limiter.now = func() time.Time { return now }

	// 5 failed attempts from same IP (with spoofed X-Forwarded-For rotating!) -> 6th blocked.
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/login", nil)
		req.RemoteAddr = "203.0.113.50:12000"
		req.Header.Set("X-Forwarded-For", "10.0.0."+string(rune('0'+i)))
		req.Header.Set("X-Real-IP", "10.0.1."+string(rune('0'+i)))
		rec := httptest.NewRecorder()

		_, _, err := svc.LoginAdmin(rec, req, cfg.AdminUser, "wrong-password")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
		}
	}

	// Attempt 6 even with CORRECT password and different spoofed XFF must be locked out for 5m.
	req6 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/login", nil)
	req6.RemoteAddr = "203.0.113.50:12001"
	req6.Header.Set("X-Forwarded-For", "192.0.2.99")
	rec6 := httptest.NewRecorder()
	_, retryAfter, err := svc.LoginAdmin(rec6, req6, cfg.AdminUser, cfg.AdminPassword)
	if !errors.Is(err, ErrRateLimited) || retryAfter < 4*time.Minute {
		t.Fatalf("expected ErrRateLimited with ~5m retryAfter, got err=%v retryAfter=%v", err, retryAfter)
	}

	// Per-username lockout also blocks from a DIFFERENT RemoteAddr.
	reqOtherIP := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/admin/login", nil)
	reqOtherIP.RemoteAddr = "198.51.100.77:9000"
	recOtherIP := httptest.NewRecorder()
	_, retryOther, err := svc.LoginAdmin(recOtherIP, reqOtherIP, cfg.AdminUser, cfg.AdminPassword)
	if !errors.Is(err, ErrRateLimited) || retryOther <= 0 {
		t.Fatalf("expected per-username lockout across IPs, got err=%v retry=%v", err, retryOther)
	}

	// After 5m lockout expires, valid login succeeds and resets counters.
	now = now.Add(DefaultLoginLockout + time.Second)
	recSuccess := httptest.NewRecorder()
	if _, _, err := svc.LoginAdmin(recSuccess, req6, cfg.AdminUser, cfg.AdminPassword); err != nil {
		t.Fatalf("expected login to succeed after lockout expired, got %v", err)
	}

	// ClientIP ignores X-Forwarded-For / X-Real-IP and handles IPv6.
	ipv6Req := httptest.NewRequest(http.MethodPost, "http://[::1]:8080/api/orders/lookup", nil)
	ipv6Req.RemoteAddr = "[::1]:45678"
	ipv6Req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ClientIP(ipv6Req); got != "::1" {
		t.Fatalf("expected ClientIP '::1', got %q", got)
	}

	// Lookup rate limit: 20 requests allowed per 60s, 21st blocked.
	for i := 1; i <= DefaultLookupMaxRequests; i++ {
		allowed, retry := svc.CheckOrderLookupRateLimit(ipv6Req)
		if !allowed || retry != 0 {
			t.Fatalf("lookup %d should be allowed, got allowed=%v retry=%v", i, allowed, retry)
		}
	}
	allowed, retry := svc.CheckOrderLookupRateLimit(ipv6Req)
	if allowed || retry <= 0 {
		t.Fatalf("21st lookup should be rate-limited, got allowed=%v retry=%v", allowed, retry)
	}
	now = now.Add(DefaultLookupWindow + time.Second)
	if allowed, _ := svc.CheckOrderLookupRateLimit(ipv6Req); !allowed {
		t.Fatal("expected lookup rate limit to reset after 60s window")
	}
}

func TestRateLimiterBoundedMemoryUnderFlood(t *testing.T) {
	rl := NewRateLimiter()
	rl.maxEntries = 100
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	rl.now = func() time.Time { return now }

	for i := 0; i < 350; i++ {
		ip := "192.0.2." + string(rune('0'+(i%10))) + "." + time.Duration(i).String()
		rl.AllowLookup(ip)
		rl.RecordLoginFailure(ip, "user-"+time.Duration(i).String())
	}

	if len(rl.lookupBuckets) > rl.maxEntries {
		t.Fatalf("lookupBuckets exceeded maxEntries: %d > %d", len(rl.lookupBuckets), rl.maxEntries)
	}
	if len(rl.loginBuckets) > rl.maxEntries {
		t.Fatalf("loginBuckets exceeded maxEntries: %d > %d", len(rl.loginBuckets), rl.maxEntries)
	}
}

func TestConcurrentAuthOperations(t *testing.T) {
	cfg := testConfig(t)
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
			req.RemoteAddr = "198.51.100.5:1000"
			rec := httptest.NewRecorder()
			tok, _, _, err := svc.EnsureCartSession(rec, req)
			if err != nil {
				t.Errorf("goroutine %d EnsureCartSession: %v", id, err)
				return
			}
			csrfTok, err := svc.EnsureCSRFToken(rec, req, ScopeCart, tok)
			if err != nil {
				t.Errorf("goroutine %d EnsureCSRFToken: %v", id, err)
				return
			}
			postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/cart/items", nil)
			postReq.Host = "127.0.0.1:8080"
			postReq.Header.Set("Origin", "http://127.0.0.1:8080")
			postReq.Header.Set(CSRFHeaderName, csrfTok)
			if err := svc.VerifyCSRF(postReq, ScopeCart, tok); err != nil {
				t.Errorf("goroutine %d VerifyCSRF: %v", id, err)
			}
			svc.CheckOrderLookupRateLimit(postReq)
		}(g)
	}
	wg.Wait()
}
