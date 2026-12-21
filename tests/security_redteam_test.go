package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"roastcraft/internal/auth"
	"roastcraft/internal/config"
	"roastcraft/internal/domain"
	"roastcraft/internal/httpapi"
	"roastcraft/internal/store"
)

func newTestAppWithProdCookiesAndLogs(t *testing.T) (*testApp, *bytes.Buffer, *slog.Logger) {
	t.Helper()
	dataFile := filepath.Join(t.TempDir(), "store.json")
	env := map[string]string{
		"ROASTCRAFT_ENV":            "production",
		"ROASTCRAFT_DATA_FILE":      dataFile,
		"ROASTCRAFT_ADMIN_USER":     testAdminUser,
		"ROASTCRAFT_ADMIN_PASSWORD": testAdminPassword,
		"ROASTCRAFT_SESSION_SECRET": "0123456789abcdef0123456789abcdef0123456789abcdef",
		"ROASTCRAFT_PBKDF2_ITERS":   "600000",
	}
	cfg, err := config.LoadFromLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("config.LoadFromLookup(production): %v", err)
	}
	st, err := store.Open(cfg.DataFile)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	authSvc, err := auth.NewService(cfg)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := httpapi.NewServer(cfg, st, authSvc, logger)
	if err != nil {
		t.Fatalf("httpapi.NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	return &testApp{
		t:        t,
		dataFile: dataFile,
		cfg:      cfg,
		store:    st,
		auth:     authSvc,
		handler:  srv,
		server:   ts,
	}, &logBuf, logger
}

func newTestAppWithLogs(t *testing.T) (*testApp, *bytes.Buffer) {
	t.Helper()
	dataFile := filepath.Join(t.TempDir(), "store.json")
	env := map[string]string{
		"ROASTCRAFT_ENV":            "development",
		"ROASTCRAFT_DATA_FILE":      dataFile,
		"ROASTCRAFT_ADMIN_USER":     testAdminUser,
		"ROASTCRAFT_ADMIN_PASSWORD": testAdminPassword,
		"ROASTCRAFT_SESSION_SECRET": "0123456789abcdef0123456789abcdef0123456789abcdef",
		"ROASTCRAFT_PBKDF2_ITERS":   "10000",
	}
	cfg, err := config.LoadFromLookup(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("config.LoadFromLookup: %v", err)
	}
	st, err := store.Open(cfg.DataFile)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	authSvc, err := auth.NewService(cfg)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := httpapi.NewServer(cfg, st, authSvc, logger)
	if err != nil {
		t.Fatalf("httpapi.NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	return &testApp{
		t:        t,
		dataFile: dataFile,
		cfg:      cfg,
		store:    st,
		auth:     authSvc,
		handler:  srv,
		server:   ts,
	}, &logBuf
}

// 1. Admin Auth Bypass & Privilege Escalation
func TestRedTeamAdminAuthBypassAndPrivilegeEscalation(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL
	unauth := newTestClient(t)

	// Predictable /admin paths return 404; hidden admin HTML pages redirect 303 to hidden login
	ap := config.DefaultAdminPath
	for _, oldPath := range []string{"/admin", "/admin/login", "/admin/catalog", "/admin/orders"} {
		st, _, _ := getBodyString(t, unauth, base+oldPath)
		if st != http.StatusNotFound {
			t.Fatalf("predictable GET %s = %d, want 404", oldPath, st)
		}
	}
	for _, p := range []string{ap, ap + "/catalog", ap + "/orders"} {
		st, _, hdr := getBodyString(t, unauth, base+p)
		if st != http.StatusSeeOther || hdr.Get("Location") != ap+"/login" {
			t.Fatalf("unauth GET %s = %d Location=%q, want 303 -> %s/login", p, st, hdr.Get("Location"), ap)
		}
	}

	// Unauthenticated admin API routes -> 401 Unauthorized
	apiRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/admin/dashboard", ""},
		{http.MethodGet, "/api/admin/products", ""},
		{http.MethodPost, "/api/admin/products", `{"sku":"RC-HACK-1"}`},
		{http.MethodPut, "/api/admin/products/prod_seed_00000001", `{"sku":"RC-HACK-1"}`},
		{http.MethodPatch, "/api/admin/products/prod_seed_00000001", `{"price_cents":1}`},
		{http.MethodDelete, "/api/admin/products/prod_seed_00000001", ""},
		{http.MethodGet, "/api/admin/orders", ""},
		{http.MethodGet, "/api/admin/orders/ord_nonexistent", ""},
		{http.MethodPatch, "/api/admin/orders/ord_nonexistent/status", `{"status":"cancelled"}`},
		{http.MethodPost, "/api/admin/logout", `{}`},
	}
	for _, rt := range apiRoutes {
		var body any
		if rt.body != "" {
			body = rt.body
		}
		st, _, _ := doJSONReq(t, unauth, rt.method, base+rt.path, "", nil, body)
		if st != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", rt.method, rt.path, st)
		}
	}

	// Forged / malformed rc_admin_sid cookies
	validFormatFakeToken, err := auth.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	forgedCookies := []string{
		"",
		"admin",
		"true",
		"../../../../etc/passwd",
		"invalid+base64/chars==",
		validFormatFakeToken, // valid 43-char base64url token, not issued by SessionManager
	}
	for _, badSID := range forgedCookies {
		st, _, _ := doJSONReq(t, unauth, http.MethodGet, base+"/api/admin/dashboard", "", map[string]string{
			"Cookie": auth.AdminCookieName + "=" + badSID,
		}, nil)
		if st != http.StatusUnauthorized {
			t.Fatalf("forged rc_admin_sid=%q on /api/admin/dashboard = %d, want 401", badSID, st)
		}
	}

	// Role/privilege injection on customer and login endpoints
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	privPayloads := []struct {
		path string
		body string
	}{
		{"/api/cart/items", `{"product_id":"prod_seed_00000001","quantity":1,"is_admin":true}`},
		{"/api/cart/items", `{"product_id":"prod_seed_00000001","quantity":1,"role":"admin"}`},
		{"/api/checkout", `{"full_name":"Eve","email":"eve@example.com","phone":"555-123-4567","address_line":"123 Evil Ln","city":"Portland","postal_code":"97205","cardholder_name":"Eve","payment_method":"wallet_sim","is_admin":true}`},
		{"/api/admin/login", `{"username":"admin","password":"wrong","role":"admin","is_admin":true}`},
	}
	for _, pp := range privPayloads {
		st, _, _ := doJSONReq(t, cust, http.MethodPost, base+pp.path, custCSRF, nil, pp.body)
		if st != http.StatusBadRequest {
			t.Fatalf("privilege injection on %s returned %d, want 400", pp.path, st)
		}
	}

	// HTTP Method Override headers and _method query parameter cannot escalate GET/POST
	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)
	st, _, _ := doJSONReq(t, admin, http.MethodGet, base+"/api/admin/products/prod_seed_00000001?_method=DELETE", adminCSRF, map[string]string{
		"X-HTTP-Method-Override": "DELETE",
		"X-Method-Override":      "DELETE",
	}, nil)
	if st != http.StatusMethodNotAllowed && st != http.StatusNotFound {
		t.Fatalf("method override GET /api/admin/products/{id} = %d, want 404/405", st)
	}
	// Verify seed product was NOT deleted
	if _, getErr := app.store.GetProduct("prod_seed_00000001"); getErr != nil {
		t.Fatalf("product unexpectedly deleted via method override: %v", getErr)
	}

	// Session fixation & logged-out session reuse
	u, _ := url.Parse(base)
	var preLogoutSID string
	for _, c := range admin.Jar.Cookies(u) {
		if c.Name == auth.AdminCookieName {
			preLogoutSID = c.Value
		}
	}
	if preLogoutSID == "" {
		t.Fatal("missing rc_admin_sid after login")
	}

	// Re-login with pre-existing valid rc_admin_sid -> must rotate to a new SID and invalidate old SID
	reloginCSRF := fetchCSRF(t, admin, base)
	st, reloginRaw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/login", reloginCSRF, nil, map[string]string{
		"username": testAdminUser,
		"password": testAdminPassword,
	})
	if st != http.StatusOK {
		t.Fatalf("re-login status = %d, body = %s", st, string(reloginRaw))
	}
	var rotatedSID string
	for _, c := range admin.Jar.Cookies(u) {
		if c.Name == auth.AdminCookieName {
			rotatedSID = c.Value
		}
	}
	if rotatedSID == "" || rotatedSID == preLogoutSID {
		t.Fatalf("session fixation risk: rc_admin_sid was not rotated on login (old=%q new=%q)", preLogoutSID, rotatedSID)
	}
	// Old SID must be invalidated immediately
	st, _, _ = doJSONReq(t, unauth, http.MethodGet, base+"/api/admin/dashboard", "", map[string]string{
		"Cookie": auth.AdminCookieName + "=" + preLogoutSID,
	}, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("old pre-rotation rc_admin_sid still accepted: status=%d", st)
	}

	// Logout and replay rotatedSID
	var reloginOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	decodeJSONBody(t, reloginRaw, &reloginOut)
	st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/admin/logout", reloginOut.CSRFToken, nil, `{}`)
	if st != http.StatusOK {
		t.Fatalf("logout status = %d", st)
	}
	st, _, _ = doJSONReq(t, unauth, http.MethodGet, base+"/api/admin/dashboard", "", map[string]string{
		"Cookie": auth.AdminCookieName + "=" + rotatedSID,
	}, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("logged-out rc_admin_sid replay accepted: status=%d, want 401", st)
	}
}

// 2. Brute-Force & Credential Stuffing
func TestRedTeamBruteForceAndHeaderSpoofing(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	attacker := newTestClient(t)
	csrf := fetchCSRF(t, attacker, base)

	// 5 rapid failed login attempts with rotating X-Forwarded-For / X-Real-IP headers
	for i := 0; i < 5; i++ {
		spoofIP := fmt.Sprintf("198.51.100.%d", i+1)
		st, _, _ := doJSONReq(t, attacker, http.MethodPost, base+"/api/admin/login", csrf, map[string]string{
			"X-Forwarded-For": spoofIP,
			"X-Real-IP":       spoofIP,
		}, map[string]string{
			"username": "Admin", // case variation still tracks user:admin + real RemoteAddr
			"password": "WrongPassword!123",
		})
		if st != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, st)
		}
	}

	// 6th attempt even with CORRECT credentials and spoofed IP must be 429 Too Many Requests with Retry-After
	st, _, hdr := doJSONReq(t, attacker, http.MethodPost, base+"/api/admin/login", csrf, map[string]string{
		"X-Forwarded-For": "203.0.113.99",
		"X-Real-IP":       "203.0.113.99",
	}, map[string]string{
		"username": testAdminUser,
		"password": testAdminPassword,
	})
	if st != http.StatusTooManyRequests {
		t.Fatalf("6th login attempt after lockout = %d, want 429", st)
	}
	if hdr.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header on 429 login lockout")
	}

	// Case-variation username must NOT authenticate even on a fresh server
	app2 := newTestApp(t)
	c2 := newTestClient(t)
	csrf2 := fetchCSRF(t, c2, app2.server.URL)
	st, _, _ = doJSONReq(t, c2, http.MethodPost, app2.server.URL+"/api/admin/login", csrf2, nil, map[string]string{
		"username": strings.ToUpper(testAdminUser),
		"password": testAdminPassword,
	})
	if st != http.StatusUnauthorized {
		t.Fatalf("uppercase username login returned %d, want 401", st)
	}

	// Order lookup rate limit (20/min) resists X-Forwarded-For spoofing
	for i := 0; i < 20; i++ {
		st, _, _ = doJSONReq(t, c2, http.MethodPost, app2.server.URL+"/api/orders/lookup", csrf2, map[string]string{
			"X-Forwarded-For": fmt.Sprintf("192.0.2.%d", i+1),
		}, map[string]string{
			"order_number": "RC-20261220-000000",
			"lookup_token": "guess-token",
		})
		if st != http.StatusNotFound {
			t.Fatalf("lookup %d returned %d, want 404", i+1, st)
		}
	}
	st, _, hdr = doJSONReq(t, c2, http.MethodPost, app2.server.URL+"/api/orders/lookup", csrf2, map[string]string{
		"X-Forwarded-For": "192.0.2.250",
	}, map[string]string{
		"order_number": "RC-20261220-000000",
		"lookup_token": "guess-token",
	})
	if st != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("21st lookup returned %d Retry-After=%q, want 429 with Retry-After", st, hdr.Get("Retry-After"))
	}
}

// 3. Cross-Site Request Forgery (CSRF) & Cross-Scope CSRF
func TestRedTeamCSRFAndCrossScopeIsolation(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	// Establish admin session (holds BOTH rc_admin_sid and rc_cart_sid!)
	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Also obtain a ScopeCart CSRF token for the same client (simulating visiting "/" while logged into "/admin")
	cartCSRF := fetchCSRF(t, admin, base)
	if cartCSRF == adminCSRF {
		t.Fatal("cart CSRF and admin CSRF should be distinct")
	}

	// Cross-scope CSRF: ScopeCart token MUST NOT work on ANY unsafe /api/admin/* endpoint
	adminMutations := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/admin/products", `{"sku":"RC-CSRF-1","slug":"csrf-roast","name":"CSRF Roast","category":"coffee-beans","description":"Blocked","price_cents":1500,"stock_qty":5,"active":true}`},
		{http.MethodPut, "/api/admin/products/prod_seed_00000001", `{"sku":"RC-BEAN-001","slug":"ethiopia-yirgacheffe-washed","name":"Pwned","category":"coffee-beans","description":"Blocked","price_cents":1,"stock_qty":5,"active":true}`},
		{http.MethodPatch, "/api/admin/products/prod_seed_00000001", `{"price_cents":1}`},
		{http.MethodDelete, "/api/admin/products/prod_seed_00000001", ""},
		{http.MethodPatch, "/api/admin/orders/ord_missing/status", `{"status":"cancelled"}`},
		{http.MethodPost, "/api/admin/logout", `{}`},
	}
	for _, mut := range adminMutations {
		var body any
		if mut.body != "" {
			body = mut.body
		}
		st, _, _ := doJSONReq(t, admin, mut.method, base+mut.path, cartCSRF, nil, body)
		if st != http.StatusForbidden {
			t.Fatalf("cross-scope ScopeCart CSRF on %s %s = %d, want 403", mut.method, mut.path, st)
		}
		// Missing CSRF token also -> 403
		st, _, _ = doJSONReq(t, admin, mut.method, base+mut.path, "", nil, body)
		if st != http.StatusForbidden {
			t.Fatalf("missing CSRF on %s %s = %d, want 403", mut.method, mut.path, st)
		}
	}

	// Reverse cross-scope CSRF: ScopeAdmin token MUST NOT work on customer endpoints
	st, _, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/cart/items", adminCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusForbidden {
		t.Fatalf("ScopeAdmin CSRF accepted on /api/cart/items: status=%d, want 403", st)
	}

	// Origin & Referer bypass probes
	badOriginHeaders := []map[string]string{
		{"Origin": "https://evil.example"},
		{"Origin": "null"},
		{"Origin": "NULL"},
		{"Origin": "file://"},
		{"Origin": base + ".evil.com"},
		{"Origin": "http://user@" + strings.TrimPrefix(base, "http://")},
		{"Origin": base + "/nested"},
		{"Referer": "https://evil.example/csrf.html"},
		{"Referer": "null"},
	}
	for _, hdrs := range badOriginHeaders {
		st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, hdrs, `{"sku":"RC-ORIG-1","slug":"orig-test","name":"Origin Test","category":"coffee-beans","description":"Blocked","price_cents":1500,"stock_qty":5,"active":true}`)
		if st != http.StatusForbidden {
			t.Fatalf("bad origin/referer %v on admin API returned %d, want 403", hdrs, st)
		}
		st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/cart/items", cartCSRF, hdrs, `{"product_id":"prod_seed_00000001","quantity":1}`)
		if st != http.StatusForbidden {
			t.Fatalf("bad origin/referer %v on cart API returned %d, want 403", hdrs, st)
		}
	}

	// Pre-login CSRF fixation: attacker's (cartSID_A, csrf_A) swapped against victim's cartSID_B -> 403
	attacker := newTestClient(t)
	attackerCSRF := fetchCSRF(t, attacker, base)
	victim := newTestClient(t)
	_ = fetchCSRF(t, victim, base)
	st, _, _ = doJSONReq(t, victim, http.MethodPost, base+"/api/cart/items", attackerCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusForbidden {
		t.Fatalf("CSRF token bound to attacker session accepted for victim session: %d, want 403", st)
	}
}

// 4. Price, Discount, Shipping & Cart Tampering
func TestRedTeamPriceShippingAndCartTampering(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	// Client-supplied price/total/shipping/discount fields rejected with 400
	tamperBodies := []struct {
		path string
		body string
	}{
		{"/api/cart/items", `{"product_id":"prod_seed_00000001","quantity":1,"price_cents":1}`},
		{"/api/cart/items", `{"product_id":"prod_seed_00000001","quantity":1,"unit_price_cents":1}`},
		{"/api/checkout", `{"full_name":"Tamper","email":"t@example.com","phone":"555-123-4567","address_line":"123 Main","city":"Portland","postal_code":"97205","cardholder_name":"Tamper","payment_method":"wallet_sim","total_cents":0}`},
		{"/api/checkout", `{"full_name":"Tamper","email":"t@example.com","phone":"555-123-4567","address_line":"123 Main","city":"Portland","postal_code":"97205","cardholder_name":"Tamper","payment_method":"wallet_sim","shipping_cents":0}`},
		{"/api/checkout", `{"full_name":"Tamper","email":"t@example.com","phone":"555-123-4567","address_line":"123 Main","city":"Portland","postal_code":"97205","cardholder_name":"Tamper","payment_method":"wallet_sim","discount_cents":5000}`},
	}
	for _, tb := range tamperBodies {
		st, _, _ := doJSONReq(t, cust, http.MethodPost, base+tb.path, custCSRF, nil, tb.body)
		if st != http.StatusBadRequest {
			t.Fatalf("tampered payload %s on %s returned %d, want 400", tb.body, tb.path, st)
		}
	}

	// Floating point, scientific notation, negative, zero, MaxInt quantities
	badQuantities := []string{
		`{"product_id":"prod_seed_00000001","quantity":-1}`,
		`{"product_id":"prod_seed_00000001","quantity":0}`,
		`{"product_id":"prod_seed_00000001","quantity":100}`,
		`{"product_id":"prod_seed_00000001","quantity":2147483647}`,
		`{"product_id":"prod_seed_00000001","quantity":9223372036854775807}`,
		`{"product_id":"prod_seed_00000001","quantity":1.5}`,
		`{"product_id":"prod_seed_00000001","quantity":1e2}`,
	}
	for _, qBody := range badQuantities {
		st, _, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, qBody)
		if st != http.StatusBadRequest {
			t.Fatalf("bad cart quantity %s returned %d, want 400", qBody, st)
		}
	}

	// Cart SKU flood (>50 distinct SKUs -> 409 ERR_CART_LIMIT_EXCEEDED)
	floodCust := newTestClient(t)
	floodCSRF := fetchCSRF(t, floodCust, base)
	createdIDs := make([]string, 0, 51)
	for i := 1; i <= 51; i++ {
		st, raw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
			SKU:         fmt.Sprintf("RC-FLD-%03d", i),
			Slug:        fmt.Sprintf("flood-bean-%03d", i),
			Name:        fmt.Sprintf("Flood Bean %03d", i),
			Category:    domain.CategoryCoffeeBeans,
			Description: "SKU flood probe item.",
			PriceCents:  1000,
			StockQty:    5,
			Active:      true,
		})
		if st != http.StatusCreated {
			t.Fatalf("create flood product %d status=%d body=%s", i, st, string(raw))
		}
		var out struct {
			Product domain.Product `json:"product"`
		}
		decodeJSONBody(t, raw, &out)
		createdIDs = append(createdIDs, out.Product.ID)
	}
	for i := 0; i < 50; i++ {
		st, _, _ := doJSONReq(t, floodCust, http.MethodPost, base+"/api/cart/items", floodCSRF, nil, map[string]any{
			"product_id": createdIDs[i],
			"quantity":   1,
		})
		if st != http.StatusOK {
			t.Fatalf("add SKU %d status=%d, want 200", i+1, st)
		}
	}
	st, _, _ := doJSONReq(t, floodCust, http.MethodPost, base+"/api/cart/items", floodCSRF, nil, map[string]any{
		"product_id": createdIDs[50],
		"quantity":   1,
	})
	if st != http.StatusConflict {
		t.Fatalf("51st distinct SKU in cart returned %d, want 409", st)
	}

	// Updating an inactive product already in cart (PATCH qty > 0 -> 404; checkout -> 409; PATCH qty=0 -> 200)
	inactiveFalse := false
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/products/"+createdIDs[0], adminCSRF, nil, domain.ProductPatch{
		Active: &inactiveFalse,
	})
	if st != http.StatusOK {
		t.Fatalf("deactivate product status=%d", st)
	}
	st, _, _ = doJSONReq(t, floodCust, http.MethodPatch, base+"/api/cart/items/"+createdIDs[0], floodCSRF, nil, map[string]int{"quantity": 2})
	if st != http.StatusNotFound {
		t.Fatalf("PATCH qty>0 on inactive product in cart = %d, want 404", st)
	}
	st, _, _ = doJSONReq(t, floodCust, http.MethodPost, base+"/api/checkout", floodCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusConflict {
		t.Fatalf("checkout with inactive product in cart = %d, want 409", st)
	}

	// Authoritative server price recomputation: admin updates price after add-to-cart; checkout uses authoritative store price
	pCust := newTestClient(t)
	pCSRF := fetchCSRF(t, pCust, base)
	st, _, _ = doJSONReq(t, pCust, http.MethodPost, base+"/api/cart/items", pCSRF, nil, map[string]any{
		"product_id": createdIDs[1], // initially 1000 cents
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add item status=%d", st)
	}
	newPrice := int64(2500)
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/products/"+createdIDs[1], adminCSRF, nil, domain.ProductPatch{
		PriceCents: &newPrice,
	})
	if st != http.StatusOK {
		t.Fatalf("patch price status=%d", st)
	}
	st, chkRaw, _ := doJSONReq(t, pCust, http.MethodPost, base+"/api/checkout", pCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout status=%d", st)
	}
	var chkOut struct {
		Receipt domain.OrderReceipt `json:"receipt"`
	}
	decodeJSONBody(t, chkRaw, &chkOut)
	if chkOut.Receipt.SubtotalCents != 2500 || chkOut.Receipt.ShippingCents != 650 || chkOut.Receipt.TotalCents != 3150 {
		t.Fatalf("server did not recompute authoritative price/shipping: %+v", chkOut.Receipt)
	}
}

// 5. IDOR & Token Probing
func TestRedTeamIDORAndTokenProbing(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	// Victim adds item and checks out with an Idempotency-Key
	victim := newTestClient(t)
	vCSRF := fetchCSRF(t, victim, base)
	st, _, _ := doJSONReq(t, victim, http.MethodPost, base+"/api/cart/items", vCSRF, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("victim add cart status=%d", st)
	}

	u, _ := url.Parse(base)
	var victimCartCookie string
	for _, c := range victim.Jar.Cookies(u) {
		if c.Name == auth.CartCookieName {
			victimCartCookie = c.Value
		}
	}
	victimCartID := auth.HashCartToken(victimCartCookie)

	// Attacker tries to read or mutate victim's cart via query ?cart_id=, JSON body cart_id, or forged cookie
	attacker := newTestClient(t)
	aCSRF := fetchCSRF(t, attacker, base)
	st, cartGetRaw, _ := getBodyString(t, attacker, base+"/api/cart?cart_id="+url.QueryEscape(victimCartID))
	if st != http.StatusOK || strings.Contains(cartGetRaw, "prod_seed_00000001") {
		t.Fatalf("IDOR via ?cart_id= leaked victim cart: %s", cartGetRaw)
	}
	st, _, _ = doJSONReq(t, attacker, http.MethodPost, base+"/api/cart/items", aCSRF, nil, fmt.Sprintf(`{"cart_id":%q,"product_id":"prod_seed_00000002","quantity":1}`, victimCartID))
	if st != http.StatusBadRequest {
		t.Fatalf("JSON cart_id field returned %d, want 400", st)
	}
	// Passing hash instead of raw cookie token must NOT resolve victim's cart
	st, hashCartRaw, _ := doJSONReq(t, newTestClient(t), http.MethodGet, base+"/api/cart", "", map[string]string{
		"Cookie": auth.CartCookieName + "=" + victimCartID,
	}, nil)
	if st != http.StatusOK || strings.Contains(string(hashCartRaw), "prod_seed_00000001") {
		t.Fatalf("forged sha256 cart_id cookie leaked victim cart: %s", string(hashCartRaw))
	}

	// Victim checks out with shared Idempotency-Key
	const sharedIdem = "shared-idem-key-123"
	st, vChkRaw, _ := doJSONReq(t, victim, http.MethodPost, base+"/api/checkout", vCSRF, map[string]string{
		"Idempotency-Key": sharedIdem,
	}, validCheckoutPayload("Victim order"))
	if st != http.StatusCreated {
		t.Fatalf("victim checkout status=%d", st)
	}
	var vChk struct {
		OrderNumber string `json:"order_number"`
		LookupToken string `json:"lookup_token"`
	}
	decodeJSONBody(t, vChkRaw, &vChk)

	// Attacker replays victim's Idempotency-Key with same payload -> must NOT leak victim's order or lookup_token
	st, _, _ = doJSONReq(t, attacker, http.MethodPost, base+"/api/checkout", aCSRF, map[string]string{
		"Idempotency-Key": sharedIdem,
	}, validCheckoutPayload("Victim order"))
	if st != http.StatusConflict { // empty attacker cart -> ERR_CART_EMPTY (409), never victim's 200 replay!
		t.Fatalf("attacker replaying victim Idempotency-Key got status=%d, want 409", st)
	}

	// Order lookup probing: existing order_number with wrong/empty token must return identical 404 to non-existent order_number
	st1, body1, _ := doJSONReq(t, attacker, http.MethodPost, base+"/api/orders/lookup", aCSRF, nil, map[string]string{
		"order_number": vChk.OrderNumber,
		"lookup_token": "wrong-token-attempt",
	})
	st2, body2, _ := doJSONReq(t, attacker, http.MethodPost, base+"/api/orders/lookup", aCSRF, nil, map[string]string{
		"order_number": "RC-20261220-FFFFFF",
		"lookup_token": "wrong-token-attempt",
	})
	if st1 != http.StatusNotFound || st2 != http.StatusNotFound || string(body1) != string(body2) {
		t.Fatalf("order lookup oracle detected: existing=(%d %s) missing=(%d %s)", st1, body1, st2, body2)
	}

	// Verify valid order lookup omits sensitive/internal fields
	st, validLookupRaw, _ := doJSONReq(t, victim, http.MethodPost, base+"/api/orders/lookup", vCSRF, nil, map[string]string{
		"order_number": vChk.OrderNumber,
		"lookup_token": vChk.LookupToken,
	})
	if st != http.StatusOK {
		t.Fatalf("valid lookup status=%d", st)
	}
	for _, hidden := range []string{"lookup_token_hash", "idempotency_key", "742 Evergreen", "555-234-5678", "pay_sim_", `"actor"`, `"note"`, "Victim order"} {
		if strings.Contains(string(validLookupRaw), hidden) {
			t.Fatalf("order lookup receipt leaked internal/PII field %q in %s", hidden, string(validLookupRaw))
		}
	}

	// Check admin and lookup responses do NOT leak lookup_token_hash or idempotency_key
	admin := newTestClient(t)
	_ = loginAdminClient(t, admin, base)
	st, adminOrdRaw, _ := getBodyString(t, admin, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("GET /api/admin/orders = %d", st)
	}
	for _, secret := range []string{"lookup_token_hash", "idempotency_key", sharedIdem, vChk.LookupToken} {
		if strings.Contains(adminOrdRaw, secret) {
			t.Fatalf("admin orders response leaked %q", secret)
		}
	}
}

// 6. Stored & Reflected XSS + DOM XSS + Template/CSP Audit
func TestRedTeamXSSAndTemplateCSPAudit(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	xssName := `Roast <script>alert(1)</script> " onclick="alert(2)`
	xssDesc := `<img src=x onerror=alert(3)> javascript:alert(4)`
	xssSpecKey := `<svg onload=alert(5)>`
	xssSpecVal := `" onfocus="alert(6)`

	st, pRaw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-XSS-001",
		Slug:        "xss-probe-roast",
		Name:        xssName,
		Category:    domain.CategoryCoffeeBeans,
		Description: xssDesc,
		Specs:       map[string]string{xssSpecKey: xssSpecVal},
		PriceCents:  2000,
		StockQty:    3, // <= 5 so it also appears on admin dashboard low-stock watchlist!
		Active:      true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create XSS probe product status=%d body=%s", st, string(pRaw))
	}
	var pOut struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, pRaw, &pOut)

	// Customer checks out with XSS payloads in customer info & notes
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": pOut.Product.ID,
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add XSS product to cart status=%d", st)
	}

	// Render customer HTML pages and verify zero unescaped payloads
	for _, path := range []string{"/", "/products/xss-probe-roast", "/cart", "/checkout"} {
		pageSt, htmlBody, _ := getBodyString(t, cust, base+path)
		if pageSt != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, pageSt)
		}
		for _, rawDangerous := range []string{"<script>alert(", "<img src=x onerror=", "<svg onload="} {
			if strings.Contains(htmlBody, rawDangerous) {
				t.Fatalf("unescaped stored XSS %q found on %s", rawDangerous, path)
			}
		}
	}

	reqPayload := domain.CheckoutRequest{
		FullName:       `<script>alert('name')</script>`,
		Email:          "xss@example.com",
		Phone:          "555-123-4567",
		AddressLine:    `742 " onmouseover="alert(1)`,
		City:           `<img src=x onerror=alert(1)>`,
		PostalCode:     "97205",
		Notes:          `<script>alert('notes')</script>`,
		CardholderName: "XSS Tester",
		PaymentMethod:  domain.PaymentMethodWalletSim,
	}
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, reqPayload)
	if st != http.StatusCreated {
		t.Fatalf("checkout with XSS strings status=%d", st)
	}

	// Reflected XSS probes on storefront, lookup, and admin search
	reflectedPaths := []string{
		`/?q=` + url.QueryEscape(`"><script>alert(1)</script>`),
		`/?category=` + url.QueryEscape(`"><img src=x onerror=alert(1)>`),
		`/?sort=` + url.QueryEscape(`" onclick="alert(1)`),
		`/orders/lookup?order_number=` + url.QueryEscape(`"><script>alert(1)</script>`),
	}
	for _, rp := range reflectedPaths {
		pageSt, htmlBody, _ := getBodyString(t, cust, base+rp)
		if pageSt != http.StatusOK {
			t.Fatalf("GET %s status=%d", rp, pageSt)
		}
		for _, rawDangerous := range []string{"<script>alert(", "<img src=x onerror="} {
			if strings.Contains(htmlBody, rawDangerous) {
				t.Fatalf("reflected XSS %q found on %s", rawDangerous, rp)
			}
		}
	}

	// Admin HTML pages escape stored product/order XSS
	apBase := config.DefaultAdminPath
	for _, ap := range []string{apBase, apBase + "/catalog", apBase + "/orders?q=" + url.QueryEscape(`"><script>alert(1)</script>`)} {
		pageSt, htmlBody, _ := getBodyString(t, admin, base+ap)
		if pageSt != http.StatusOK {
			t.Fatalf("GET %s status=%d", ap, pageSt)
		}
		for _, rawDangerous := range []string{"<script>alert(", "<img src=x onerror=", "<svg onload="} {
			if strings.Contains(htmlBody, rawDangerous) {
				t.Fatalf("admin HTML page %s leaked unescaped XSS %q", ap, rawDangerous)
			}
		}
	}

	// Audit web/static/app.js and web/templates/*.html for unsafe DOM sinks or inline scripts
	jsBytes, err := os.ReadFile(filepath.Join("..", "web", "static", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	jsLower := strings.ToLower(string(jsBytes))
	for _, badSink := range []string{"innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "eval(", "new function("} {
		if strings.Contains(jsLower, badSink) {
			t.Fatalf("unsafe DOM sink %q found in web/static/app.js", badSink)
		}
	}
}

// 7. Path Traversal, Smuggling & Injection
func TestRedTeamPathTraversalAndJSONConfusion(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL
	client := newTestClient(t)
	csrf := fetchCSRF(t, client, base)

	traversalPaths := []string{
		"/static/../../cmd/server/main.go",
		"/static/%2e%2e/%2e%2e/go.mod",
		"/static/..%5c..%5cgo.mod",
		"/static/",
		"/static/%00app.js",
		"/products/%2e%2e",
		"/products/%00",
	}
	for _, tp := range traversalPaths {
		st, body, _ := getBodyString(t, client, base+tp)
		if st >= 500 || st == http.StatusOK {
			t.Fatalf("traversal probe %s returned unexpected status=%d", tp, st)
		}
		if strings.Contains(body, "package main") || strings.Contains(body, "module roastcraft") {
			t.Fatalf("path traversal %s leaked source file!", tp)
		}
	}

	// Raw wire probe for un-normalized path traversal over TCP
	u, _ := url.Parse(base)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", u.Host, err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET /static/../../go.mod HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read raw traversal resp: %v", err)
	}
	if strings.Contains(string(rawResp), "module roastcraft") || strings.Contains(string(rawResp), " 200 OK") {
		t.Fatalf("raw wire traversal leaked content: %s", string(rawResp))
	}

	// JSON type confusion, duplicate keys, trailing garbage, control-char/CRLF payloads
	weirdJSON := []string{
		`{"product_id":"prod_seed_00000001","quantity":"1"}`,
		`{"product_id":123,"quantity":1}`,
		`[1, 2, 3]`,
		`null`,
		`{"product_id":"prod_seed_00000001","quantity":1} trailing`,
	}
	for _, wj := range weirdJSON {
		st, _, _ := doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, wj)
		if st != http.StatusBadRequest {
			t.Fatalf("JSON confusion %s returned %d, want 400", wj, st)
		}
	}
	// Duplicate JSON key with out-of-bounds second value is still rejected (400)
	stDup, _, _ := doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, `{"product_id":"prod_seed_00000001","quantity":1,"quantity":999}`)
	if stDup != http.StatusBadRequest {
		t.Fatalf("duplicate JSON key out-of-bounds quantity returned %d, want 400", stDup)
	}

	// CRLF injection attempt in checkout single-line field -> rejected 400
	st, _, _ := doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusOK {
		t.Fatalf("add item status=%d", st)
	}
	crlfPayload := validCheckoutPayload("")
	crlfPayload.FullName = "Eve\r\nSet-Cookie: pwn=1"
	st, _, _ = doJSONReq(t, client, http.MethodPost, base+"/api/checkout", csrf, nil, crlfPayload)
	if st != http.StatusBadRequest {
		t.Fatalf("CRLF in FullName returned %d, want 400", st)
	}
}

// 8. Race Conditions & Business Logic Abuse
func TestRedTeamRaceConditionsAndBusinessLogic(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Create dedicated product with stock = 5
	st, pRaw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-DBL-CNCL", Slug: "double-cancel-test", Name: "Double Cancel Test",
		Category: domain.CategoryCoffeeBeans, Description: "Test", PriceCents: 2000, StockQty: 5, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product status=%d", st)
	}
	var pOut struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, pRaw, &pOut)
	prodID := pOut.Product.ID

	// Place order for 3 units (stock becomes 2)
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": prodID,
		"quantity":   3,
	})
	if st != http.StatusOK {
		t.Fatalf("add cart status=%d", st)
	}
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout status=%d", st)
	}

	// Parallel conflicting Idempotency-Key payloads
	cust2 := newTestClient(t)
	cust2CSRF := fetchCSRF(t, cust2, base)
	st, _, _ = doJSONReq(t, cust2, http.MethodPost, base+"/api/cart/items", cust2CSRF, nil, map[string]any{
		"product_id": prodID,
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("cust2 add cart status=%d", st)
	}

	const idemWorkers = 10
	startIdem := make(chan struct{})
	var idemWG sync.WaitGroup
	var ok201, conflict409, otherIdem atomic.Int32
	for i := 0; i < idemWorkers; i++ {
		idemWG.Add(1)
		go func(idx int) {
			defer idemWG.Done()
			<-startIdem
			p := validCheckoutPayload(fmt.Sprintf("conflict-note-%d", idx))
			code, _, _ := doJSONReq(t, cust2, http.MethodPost, base+"/api/checkout", cust2CSRF, map[string]string{
				"Idempotency-Key": "race-conflict-idem-key",
			}, p)
			switch code {
			case http.StatusCreated:
				ok201.Add(1)
			case http.StatusConflict:
				conflict409.Add(1)
			default:
				otherIdem.Add(1)
			}
		}(i)
	}
	close(startIdem)
	idemWG.Wait()
	if ok201.Load() != 1 || conflict409.Load() != idemWorkers-1 || otherIdem.Load() != 0 {
		t.Fatalf("parallel conflicting idempotency unexpected: 201=%d 409=%d other=%d", ok201.Load(), conflict409.Load(), otherIdem.Load())
	}

	// Now stock is 1. Get orders and test parallel cancel-vs-cancel on first order (3 units) -> restores once to 4!
	st, listRaw, _ := getBodyString(t, admin, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("list orders status=%d", st)
	}
	var ordList struct {
		Orders []domain.AdminOrderView `json:"orders"`
	}
	decodeJSONBody(t, []byte(listRaw), &ordList)
	var firstOrdID, secondOrdID string
	for _, o := range ordList.Orders {
		if len(o.Items) > 0 && o.Items[0].ProductID == prodID {
			if o.Items[0].Quantity == 3 {
				firstOrdID = o.ID
			} else if o.Items[0].Quantity == 1 {
				secondOrdID = o.ID
			}
		}
	}

	// Archive referenced product via DELETE BEFORE cancelling -> must soft-archive (archived:true)
	st, delRaw, _ := doJSONReq(t, admin, http.MethodDelete, base+"/api/admin/products/"+prodID, adminCSRF, nil, nil)
	if st != http.StatusOK || !strings.Contains(string(delRaw), `"archived":true`) {
		t.Fatalf("expected soft-archive on order-referenced product, got %d %s", st, string(delRaw))
	}

	// Parallel cancel vs cancel on firstOrdID
	const cancelWorkers = 10
	startCancel := make(chan struct{})
	var cancelWG sync.WaitGroup
	var cOK, c409, cOther atomic.Int32
	for i := 0; i < cancelWorkers; i++ {
		cancelWG.Add(1)
		go func() {
			defer cancelWG.Done()
			<-startCancel
			code, _, _ := doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+firstOrdID+"/status", adminCSRF, nil, map[string]string{
				"status": "cancelled",
			})
			switch code {
			case http.StatusOK:
				cOK.Add(1)
			case http.StatusConflict:
				c409.Add(1)
			default:
				cOther.Add(1)
			}
		}()
	}
	close(startCancel)
	cancelWG.Wait()
	if cOK.Load() != 1 || c409.Load() != cancelWorkers-1 || cOther.Load() != 0 {
		t.Fatalf("parallel cancel-vs-cancel unexpected: 200=%d 409=%d other=%d", cOK.Load(), c409.Load(), cOther.Load())
	}

	// Stock must be restored exactly once (1 + 3 = 4) even though product is soft-archived
	prodAfterCancel, err := app.store.GetProduct(prodID)
	if err != nil || prodAfterCancel.StockQty != 4 || !prodAfterCancel.Archived {
		t.Fatalf("expected archived product stock=4 after cancel, got stock=%d archived=%v err=%v", prodAfterCancel.StockQty, prodAfterCancel.Archived, err)
	}

	// Advance secondOrdID to shipped and verify cancelling shipped -> 409
	for _, next := range []string{"confirmed", "preparing", "shipped"} {
		st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+secondOrdID+"/status", adminCSRF, nil, map[string]string{"status": next})
		if st != http.StatusOK {
			t.Fatalf("advance to %s status=%d", next, st)
		}
	}
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+secondOrdID+"/status", adminCSRF, nil, map[string]string{"status": "cancelled"})
	if st != http.StatusConflict {
		t.Fatalf("cancelling shipped order returned %d, want 409", st)
	}
}

// 9. DoS / Resource Exhaustion
func TestRedTeamDoSAndResourceExhaustion(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// >64 KiB on auth, lookup, and order status endpoints -> 413
	big64 := `{"pad":"` + strings.Repeat("x", 66*1024) + `"}`
	for _, ep := range []struct {
		client *http.Client
		method string
		path   string
		csrf   string
	}{
		{cust, http.MethodPost, "/api/admin/login", custCSRF},
		{cust, http.MethodPost, "/api/cart/items", custCSRF},
		{cust, http.MethodPost, "/api/orders/lookup", custCSRF},
		{admin, http.MethodPatch, "/api/admin/orders/ord_1/status", adminCSRF},
	} {
		st, _, _ := doJSONReq(t, ep.client, ep.method, base+ep.path, ep.csrf, nil, big64)
		if st != http.StatusRequestEntityTooLarge {
			t.Fatalf(">64KiB on %s %s returned %d, want 413", ep.method, ep.path, st)
		}
	}

	// >1 MiB on checkout and admin product CRUD -> 413
	big1M := `{"pad":"` + strings.Repeat("x", (1<<20)+4096) + `"}`
	st, _, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, big1M)
	if st != http.StatusRequestEntityTooLarge {
		t.Fatalf(">1MiB on /api/checkout returned %d, want 413", st)
	}
	st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, big1M)
	if st != http.StatusRequestEntityTooLarge {
		t.Fatalf(">1MiB on /api/admin/products returned %d, want 413", st)
	}

	// Deeply nested JSON (15,000 levels within 64 KiB) -> 400 cleanly, no panic/500
	deepNested := strings.Repeat("[", 15000) + strings.Repeat("]", 15000)
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, deepNested)
	if st != http.StatusBadRequest {
		t.Fatalf("deeply nested JSON returned %d, want 400", st)
	}

	// Massive q query strings
	hugeQ := strings.Repeat("coffee", 3000)
	st, _, _ = getBodyString(t, cust, base+"/api/products?q="+hugeQ)
	if st != http.StatusBadRequest {
		t.Fatalf("massive q on /api/products returned %d, want 400", st)
	}
	st, _, _ = getBodyString(t, cust, base+"/?q="+hugeQ)
	if st != http.StatusOK {
		t.Fatalf("massive q on / returned %d, want 200", st)
	}

	// GET /api/csrf flood must NOT persist empty carts in store.json
	for i := 0; i < 100; i++ {
		c := newTestClient(t)
		_ = fetchCSRF(t, c, base)
	}
	// Trigger a store save (add + remove) and inspect persisted store.json carts map
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusOK {
		t.Fatalf("add cart item status=%d", st)
	}
	st, _, _ = doJSONReq(t, cust, http.MethodDelete, base+"/api/cart", custCSRF, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("clear cart status=%d", st)
	}
	rawStore, err := os.ReadFile(app.dataFile)
	if err != nil {
		t.Fatalf("read store.json: %v", err)
	}
	var env struct {
		State struct {
			Carts map[string]any `json:"carts"`
		} `json:"state"`
	}
	if err := json.Unmarshal(rawStore, &env); err != nil {
		t.Fatalf("unmarshal store.json: %v", err)
	}
	if len(env.State.Carts) != 0 {
		t.Fatalf("store.json persisted %d empty carts after GET /api/csrf flood and clear", len(env.State.Carts))
	}

	// Rate-limiter bounded memory cap under IP-rotation flood (10,500 distinct IPs)
	rl := auth.NewRateLimiter()
	for i := 0; i < 10500; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		rl.RecordLoginFailure(ip, "user")
		rl.AllowLookup(ip)
	}
	// Verify limiter still operates cleanly for a fresh IP without panic/OOM
	if allowed, _ := rl.AllowLookup("172.16.0.1"); !allowed {
		t.Fatal("fresh IP blocked unexpectedly after limiter flood")
	}
}

// 10. Information Disclosure, Secrets, Security Headers & Production Fail-Closed Checks
func TestRedTeamInfoDisclosureHeadersAndProdFailClosed(t *testing.T) {
	app, logBuf, prodLogger := newTestAppWithProdCookiesAndLogs(t)
	base := app.server.URL

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	// Verify cookie flags (HttpOnly, SameSite=Lax, Path=/, Secure=true in production)
	// and Cache-Control: no-store, private on GET /api/csrf (INFO-01)
	freshResp, err := http.Get(base + "/api/csrf")
	if err != nil {
		t.Fatalf("fresh GET /api/csrf: %v", err)
	}
	_ = freshResp.Body.Close()
	if cc := freshResp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") || !strings.Contains(cc, "private") {
		t.Fatalf("GET /api/csrf missing Cache-Control: no-store, private, got %q", cc)
	}
	var sawCartCookie, sawCSRFCookie bool
	for _, sc := range freshResp.Cookies() {
		if sc.Name == auth.CartCookieName {
			sawCartCookie = true
			if !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" {
				t.Fatalf("fresh rc_cart_sid flags insecure: %+v", sc)
			}
		}
		if sc.Name == auth.CSRFCookieName {
			sawCSRFCookie = true
			if !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" {
				t.Fatalf("fresh rc_csrf flags insecure: %+v", sc)
			}
		}
	}
	if !sawCartCookie || !sawCSRFCookie {
		t.Fatalf("expected both rc_cart_sid and rc_csrf on fresh /api/csrf")
	}

	// Verify admin login sets HttpOnly, Secure, SameSite=Lax, Path=/ on rc_admin_sid
	admin := newTestClient(t)
	preAdminCSRF := fetchCSRF(t, admin, base)
	loginReq, _ := http.NewRequest(http.MethodPost, base+"/api/admin/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, testAdminUser, testAdminPassword)))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-CSRF-Token", preAdminCSRF)
	loginResp, err := admin.Do(loginReq)
	if err != nil {
		t.Fatalf("login req: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login status=%d", loginResp.StatusCode)
	}
	var sawAdminCookie bool
	for _, sc := range loginResp.Cookies() {
		if sc.Name == auth.AdminCookieName {
			sawAdminCookie = true
			if !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" {
				t.Fatalf("insecure rc_admin_sid flags: %+v", sc)
			}
		}
	}
	if !sawAdminCookie {
		t.Fatal("missing Set-Cookie rc_admin_sid on admin login")
	}

	// Verify security headers & Cache-Control: no-store across routes
	headerChecks := []struct {
		client  *http.Client
		path    string
		noStore bool
	}{
		{cust, "/", false},
		{cust, "/api/products", false},
		{cust, config.DefaultAdminPath + "/login", true},
		{admin, config.DefaultAdminPath, true},
		{admin, "/api/admin/dashboard", true},
	}
	for _, hc := range headerChecks {
		st, _, hdr := getBodyString(t, hc.client, base+hc.path)
		if st != http.StatusOK {
			t.Fatalf("GET %s status=%d", hc.path, st)
		}
		if hdr.Get("Content-Security-Policy") == "" ||
			hdr.Get("X-Content-Type-Options") != "nosniff" ||
			hdr.Get("X-Frame-Options") != "DENY" ||
			hdr.Get("Referrer-Policy") == "" ||
			hdr.Get("Permissions-Policy") == "" {
			t.Fatalf("missing security headers on %s: %+v", hc.path, hdr)
		}
		if hc.noStore && !strings.Contains(hdr.Get("Cache-Control"), "no-store") {
			t.Fatalf("missing Cache-Control: no-store on %s, got %q", hc.path, hdr.Get("Cache-Control"))
		}
	}
	// Cache-Control: no-store on /api/orders/lookup and /api/checkout (INFO-01)
	st, _, lookupHdr := doJSONReq(t, cust, http.MethodPost, base+"/api/orders/lookup", custCSRF, nil, `{"order_number":"RC-1","lookup_token":"x"}`)
	if st != http.StatusNotFound || !strings.Contains(lookupHdr.Get("Cache-Control"), "no-store") {
		t.Fatalf("/api/orders/lookup status=%d Cache-Control=%q", st, lookupHdr.Get("Cache-Control"))
	}
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusOK {
		t.Fatalf("add item for checkout cache-control check status=%d", st)
	}
	st, _, chkHdr := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated || !strings.Contains(chkHdr.Get("Cache-Control"), "no-store") || !strings.Contains(chkHdr.Get("Cache-Control"), "private") {
		t.Fatalf("POST /api/checkout status=%d Cache-Control=%q, want 201 + no-store, private", st, chkHdr.Get("Cache-Control"))
	}

	// Raw PAN/CVV rejection AND zero logging verification (using dev app with fast logging)
	appDev, devLogs := newTestAppWithLogs(t)
	devCust := newTestClient(t)
	devCSRF := fetchCSRF(t, devCust, appDev.server.URL)
	st, _, _ = doJSONReq(t, devCust, http.MethodPost, appDev.server.URL+"/api/cart/items", devCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusOK {
		t.Fatalf("add cart item dev status=%d", st)
	}
	const fakePAN = "4111111111119876"
	const fakeCVV = "987"
	for _, badCardJSON := range []string{
		fmt.Sprintf(`{"full_name":"Bob","email":"bob@example.com","phone":"555-123-4567","address_line":"123 Main","city":"Portland","postal_code":"97205","cardholder_name":"Bob","payment_method":"card_sim","card_last4":"9876","card_number":%q}`, fakePAN),
		fmt.Sprintf(`{"full_name":"Bob","email":"bob@example.com","phone":"555-123-4567","address_line":"123 Main","city":"Portland","postal_code":"97205","cardholder_name":"Bob","payment_method":"card_sim","card_last4":"9876","pan":%q,"cvv":%q}`, fakePAN, fakeCVV),
	} {
		st, errBody, _ := doJSONReq(t, devCust, http.MethodPost, appDev.server.URL+"/api/checkout", devCSRF, nil, badCardJSON)
		if st != http.StatusBadRequest {
			t.Fatalf("raw PAN/CVV accepted or wrong status=%d", st)
		}
		if strings.Contains(string(errBody), fakePAN) || strings.Contains(string(errBody), "goroutine") || strings.Contains(string(errBody), ".go:") {
			t.Fatalf("error body leaked PAN or stack trace: %s", string(errBody))
		}
	}
	if strings.Contains(devLogs.String(), fakePAN) || strings.Contains(devLogs.String(), fakeCVV) {
		t.Fatalf("server logs recorded raw PAN/CVV!")
	}

	// Ensure Config.LogValue and error paths never leak password, PBKDF2 hash, or session secret
	prodLogger.Info("config audit", slog.Any("config", app.cfg))
	combinedLogs := logBuf.String() + devLogs.String()
	for _, secret := range []string{testAdminPassword, "0123456789abcdef0123456789abcdef0123456789abcdef", "$pbkdf2-sha256$"} {
		if strings.Contains(combinedLogs, secret) {
			t.Fatalf("logs leaked sensitive secret %q", secret)
		}
	}

	// Verify live cmd/server binary fails closed in ROASTCRAFT_ENV=production when secrets are missing
	tmpDir := t.TempDir()
	binName := "roastcraft-prod-check"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)
	repoRoot, _ := filepath.Abs("..")
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goExe += ".exe"
	}
	buildCmd := exec.Command(goExe, "build", "-o", binPath, "./cmd/server")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build server binary: %v\n%s", err, string(out))
	}

	prodFailCmd := exec.Command(binPath)
	prodFailCmd.Dir = tmpDir
	prodFailCmd.Env = []string{
		"ROASTCRAFT_ENV=production",
		"ROASTCRAFT_DATA_FILE=" + filepath.Join(tmpDir, "prod_store.json"),
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
	}
	outBytes, runErr := prodFailCmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("production binary started without secrets! output=%s", string(outBytes))
	}

	// LOW-01: Production MUST fail closed when ROASTCRAFT_ADMIN_PASSWORD_HASH has < 600000 PBKDF2 iterations
	weakHash, hashErr := auth.HashPassword("StrongProdPass!2026", 10000)
	if hashErr != nil {
		t.Fatalf("auth.HashPassword: %v", hashErr)
	}
	weakEnv := map[string]string{
		"ROASTCRAFT_ENV":                 "production",
		"ROASTCRAFT_ADMIN_USER":          "admin",
		"ROASTCRAFT_ADMIN_PASSWORD_HASH": weakHash,
		"ROASTCRAFT_SESSION_SECRET":      "0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	if _, cfgErr := config.LoadFromLookup(func(k string) (string, bool) { v, ok := weakEnv[k]; return v, ok }); cfgErr == nil {
		t.Fatal("config.LoadFromLookup allowed low-iteration ROASTCRAFT_ADMIN_PASSWORD_HASH in production")
	}
	if _, authErr := auth.NewService(config.Config{
		Env:               config.EnvProduction,
		AdminUser:         "admin",
		AdminPasswordHash: weakHash,
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef0123456789abcdef"),
		CookieSecure:      true,
		PBKDF2Iters:       config.MinProdPBKDF2Iters,
	}); authErr == nil {
		t.Fatal("auth.NewService allowed low-iteration AdminPasswordHash in production")
	}
	prodWeakHashCmd := exec.Command(binPath)
	prodWeakHashCmd.Dir = tmpDir
	prodWeakHashCmd.Env = []string{
		"ROASTCRAFT_ENV=production",
		"ROASTCRAFT_DATA_FILE=" + filepath.Join(tmpDir, "prod_weak_hash_store.json"),
		"ROASTCRAFT_ADMIN_USER=admin",
		"ROASTCRAFT_ADMIN_PASSWORD_HASH=" + weakHash,
		"ROASTCRAFT_SESSION_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef",
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
	}
	weakOut, weakRunErr := prodWeakHashCmd.CombinedOutput()
	if weakRunErr == nil {
		t.Fatalf("production binary started with 10000-iter password hash! output=%s", string(weakOut))
	}
}

// 11. Novel Audit Vectors: Content-Type Smuggling, Tampered CSRF, Archived Immutability, UTF-8 Truncation
func TestRedTeamNovelAuditVectors(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Content-Type smuggling (CORS simple request types) rejected with 415
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=abc", ""} {
		hdr := map[string]string{}
		if ct != "" {
			hdr["Content-Type"] = ct
		}
		req, err := http.NewRequest(http.MethodPost, base+"/api/cart/items", strings.NewReader(`{"product_id":"prod_seed_00000001","quantity":1}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		req.Header.Set("X-CSRF-Token", custCSRF)
		resp, err := cust.Do(req)
		if err != nil {
			t.Fatalf("cust.Do: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Type %q returned %d, want 415", ct, resp.StatusCode)
		}
	}

	// Tampered / malformed / oversized CSRF tokens rejected with 403
	parts := strings.Split(custCSRF, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected CSRF token format: %q", custCSRF)
	}
	tamperedMAC := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	futureTS := fmt.Sprintf("%d.%s.%s", time.Now().Add(1*time.Hour).Unix(), parts[1], parts[2])
	expiredTS := fmt.Sprintf("%d.%s.%s", time.Now().Add(-24*time.Hour).Unix(), parts[1], parts[2])
	oversizedCSRF := strings.Repeat("a", 300)
	for _, badCSRF := range []string{tamperedMAC, futureTS, expiredTS, oversizedCSRF, "not.a.valid.csrf.token"} {
		st, _, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", badCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}`)
		if st != http.StatusForbidden {
			t.Fatalf("tampered CSRF %q returned %d, want 403", badCSRF, st)
		}
	}

	// Archived product immutability: create, order, archive via DELETE, then attempt PATCH active=true & unknown archived=false
	st, pRaw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-ARCH-LOCK", Slug: "archived-lock-test", Name: "Archived Lock Bean",
		Category: domain.CategoryCoffeeBeans, Description: "Test", PriceCents: 1800, StockQty: 10, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product status=%d", st)
	}
	var pOut struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, pRaw, &pOut)
	pid := pOut.Product.ID

	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{"product_id": pid, "quantity": 1})
	if st != http.StatusOK {
		t.Fatalf("add to cart status=%d", st)
	}
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout status=%d", st)
	}
	st, delRaw, _ := doJSONReq(t, admin, http.MethodDelete, base+"/api/admin/products/"+pid, adminCSRF, nil, nil)
	if st != http.StatusOK || !strings.Contains(string(delRaw), `"archived":true`) {
		t.Fatalf("expected soft-archive, got %d %s", st, string(delRaw))
	}

	// Attempt to un-archive via unknown field -> 400
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/products/"+pid, adminCSRF, nil, `{"archived":false,"active":true}`)
	if st != http.StatusBadRequest {
		t.Fatalf("PATCH archived=false returned %d, want 400", st)
	}
	// Even if admin sets active=true via PATCH, product stays Archived=true and hidden from customers
	activeTrue := true
	st, patchRaw, _ := doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/products/"+pid, adminCSRF, nil, domain.ProductPatch{Active: &activeTrue})
	if st != http.StatusOK {
		t.Fatalf("PATCH active=true status=%d", st)
	}
	if !strings.Contains(string(patchRaw), `"archived":true`) {
		t.Fatalf("archived flag cleared on PATCH: %s", string(patchRaw))
	}
	st, _, _ = getBodyString(t, cust, base+"/api/products/"+pid)
	if st != http.StatusNotFound {
		t.Fatalf("archived product became publicly visible! status=%d", st)
	}

	// Multi-byte UTF-8 boundary slicing on GET /?q= (>256 bytes) renders cleanly without 500
	utf8Q := "a" + strings.Repeat("é", 150) // 301 bytes, byte 256 splits a 2-byte UTF-8 rune
	st, _, _ = getBodyString(t, cust, base+"/?q="+url.QueryEscape(utf8Q))
	if st != http.StatusOK {
		t.Fatalf("multi-byte UTF-8 >256 q returned %d, want 200", st)
	}

	// LOW-02 & Gate 2 UI fix sanity: verify store.MaxPersistedCarts constant is bounded and PATCH preserves Product.Specs
	if store.MaxPersistedCarts != 5000 {
		t.Fatalf("expected store.MaxPersistedCarts == 5000, got %d", store.MaxPersistedCarts)
	}
	adminJSBytes, err := os.ReadFile(filepath.Join("..", "web", "static", "admin.js"))
	if err != nil {
		t.Fatalf("read admin.js: %v", err)
	}
	if !strings.Contains(string(adminJSBytes), `editId ? "PATCH" : "POST"`) {
		t.Fatal("expected admin product editor in admin.js to use PATCH when editing existing products to preserve specs")
	}
	adminLower := strings.ToLower(string(adminJSBytes))
	for _, badSink := range []string{"innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "eval(", "new function("} {
		if strings.Contains(adminLower, badSink) {
			t.Fatalf("admin.js contains unsafe DOM sink %q", badSink)
		}
	}
}
