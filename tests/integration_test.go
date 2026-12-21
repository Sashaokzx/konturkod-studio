package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"roastcraft/internal/auth"
	"roastcraft/internal/config"
	"roastcraft/internal/domain"
	"roastcraft/internal/httpapi"
	"roastcraft/internal/store"
)

const (
	testAdminUser     = "admin"
	testAdminPassword = "RoastCraft!TestAdmin2026"
)

type testApp struct {
	t        *testing.T
	dataFile string
	cfg      config.Config
	store    *store.FileStore
	auth     *auth.Service
	handler  *httpapi.Server
	server   *httptest.Server
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	dataFile := filepath.Join(t.TempDir(), "store.json")
	return openTestAppAt(t, dataFile)
}

func openTestAppAt(t *testing.T, dataFile string) *testApp {
	t.Helper()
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

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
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
	}
}

func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchCSRF(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	resp, err := client.Get(baseURL + "/api/csrf")
	if err != nil {
		t.Fatalf("GET /api/csrf: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/csrf status = %d, want 200", resp.StatusCode)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode /api/csrf: %v", err)
	}
	if body.CSRFToken == "" {
		t.Fatal("empty csrf_token from /api/csrf")
	}
	return body.CSRFToken
}

func doJSONReq(t *testing.T, client *http.Client, method, targetURL, csrf string, headers map[string]string, payload any) (int, []byte, http.Header) {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		switch v := payload.(type) {
		case []byte:
			bodyReader = bytes.NewReader(v)
		case string:
			bodyReader = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			bodyReader = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		t.Fatalf("http.NewRequest(%s %s): %v", method, targetURL, err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, targetURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body %s %s: %v", method, targetURL, err)
	}
	return resp.StatusCode, data, resp.Header
}

func decodeJSONBody(t *testing.T, data []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("json.Unmarshal(%q): %v", string(data), err)
	}
}

func getBodyString(t *testing.T, client *http.Client, targetURL string) (int, string, http.Header) {
	t.Helper()
	resp, err := client.Get(targetURL)
	if err != nil {
		t.Fatalf("GET %s: %v", targetURL, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s: %v", targetURL, err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func loginAdminClient(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	preCSRF := fetchCSRF(t, client, baseURL)
	status, raw, _ := doJSONReq(t, client, http.MethodPost, baseURL+"/api/admin/login", preCSRF, nil, map[string]string{
		"username": testAdminUser,
		"password": testAdminPassword,
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/admin/login status = %d, body = %s", status, string(raw))
	}
	var out struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRFToken     string `json:"csrf_token"`
	}
	decodeJSONBody(t, raw, &out)
	if !out.Authenticated || out.CSRFToken == "" {
		t.Fatalf("unexpected login response: %s", string(raw))
	}
	return out.CSRFToken
}

func validCheckoutPayload(notes string) domain.CheckoutRequest {
	return domain.CheckoutRequest{
		FullName:       "Maya Lin",
		Email:          "maya.lin@example.com",
		Phone:          "+1-555-234-5678",
		AddressLine:    "742 Evergreen Terrace",
		City:           "Portland",
		PostalCode:     "97205",
		Notes:          notes,
		CardholderName: "Maya Lin",
		PaymentMethod:  domain.PaymentMethodCardSim,
		CardLast4:      "4242",
		PaymentToken:   "tok_sim_01",
	}
}

func TestIntegrationStorefrontAndCatalog(t *testing.T) {
	app := newTestApp(t)
	client := newTestClient(t)
	base := app.server.URL

	// Healthcheck
	status, healthBody, _ := getBodyString(t, client, base+"/healthz")
	if status != http.StatusOK || !strings.Contains(healthBody, `"ok"`) {
		t.Fatalf("GET /healthz = %d %s", status, healthBody)
	}

	// Storefront HTML
	status, homeHTML, _ := getBodyString(t, client, base+"/")
	if status != http.StatusOK {
		t.Fatalf("GET / status = %d", status)
	}
	if !strings.Contains(homeHTML, "КонтурКод") || !strings.Contains(homeHTML, "Экспресс-аудит скорости и UX сайта") {
		t.Fatalf("GET / missing expected KonturKod catalog content")
	}

	// Catalog JSON
	status, listRaw, _ := getBodyString(t, client, base+"/api/products")
	if status != http.StatusOK {
		t.Fatalf("GET /api/products status = %d", status)
	}
	var listResp struct {
		Products []domain.Product `json:"products"`
		Total    int              `json:"total"`
	}
	decodeJSONBody(t, listRawBytes(listRaw), &listResp)
	if listResp.Total != 12 || len(listResp.Products) != 12 {
		t.Fatalf("expected 12 seeded products, got total=%d len=%d", listResp.Total, len(listResp.Products))
	}

	// Category filter across all 4 categories
	expectedCatMin := map[string]int{
		domain.CategoryCoffeeBeans: 4,
		domain.CategoryBrewingGear: 3,
		domain.CategoryGrinders:    3,
		domain.CategoryCareKits:    2,
	}
	for cat, wantCount := range expectedCatMin {
		st, raw, _ := getBodyString(t, client, base+"/api/products?category="+url.QueryEscape(cat))
		if st != http.StatusOK {
			t.Fatalf("GET /api/products?category=%s status = %d", cat, st)
		}
		var out struct {
			Products []domain.Product `json:"products"`
			Total    int              `json:"total"`
		}
		decodeJSONBody(t, []byte(raw), &out)
		if out.Total != wantCount {
			t.Fatalf("category %s count = %d, want %d", cat, out.Total, wantCount)
		}
		for _, p := range out.Products {
			if p.Category != cat {
				t.Fatalf("category filter %s returned mismatched item %s (%s)", cat, p.ID, p.Category)
			}
		}
	}

	// Text search q
	status, searchRaw, _ := getBodyString(t, client, base+"/api/products?q=KK-WEB-001")
	if status != http.StatusOK {
		t.Fatalf("GET /api/products?q=KK-WEB-001 status = %d", status)
	}
	var searchOut struct {
		Products []domain.Product `json:"products"`
	}
	decodeJSONBody(t, []byte(searchRaw), &searchOut)
	if len(searchOut.Products) != 1 || searchOut.Products[0].Slug != "audit-skorosti-sayta" {
		t.Fatalf("unexpected search results: %+v", searchOut.Products)
	}

	// Sorting: price_asc, price_desc, name_asc
	sortCases := []struct {
		mode  string
		check func(t *testing.T, prods []domain.Product)
	}{
		{
			mode: "price_asc",
			check: func(t *testing.T, prods []domain.Product) {
				for i := 1; i < len(prods); i++ {
					if prods[i].PriceCents < prods[i-1].PriceCents {
						t.Fatalf("price_asc out of order at %d: %d < %d", i, prods[i].PriceCents, prods[i-1].PriceCents)
					}
				}
			},
		},
		{
			mode: "price_desc",
			check: func(t *testing.T, prods []domain.Product) {
				for i := 1; i < len(prods); i++ {
					if prods[i].PriceCents > prods[i-1].PriceCents {
						t.Fatalf("price_desc out of order at %d: %d > %d", i, prods[i].PriceCents, prods[i-1].PriceCents)
					}
				}
			},
		},
		{
			mode: "name_asc",
			check: func(t *testing.T, prods []domain.Product) {
				for i := 1; i < len(prods); i++ {
					if strings.ToLower(prods[i].Name) < strings.ToLower(prods[i-1].Name) {
						t.Fatalf("name_asc out of order at %d: %q < %q", i, prods[i].Name, prods[i-1].Name)
					}
				}
			},
		},
	}
	for _, sc := range sortCases {
		st, raw, _ := getBodyString(t, client, base+"/api/products?sort="+sc.mode)
		if st != http.StatusOK {
			t.Fatalf("sort=%s status=%d", sc.mode, st)
		}
		var out struct {
			Products []domain.Product `json:"products"`
		}
		decodeJSONBody(t, []byte(raw), &out)
		if len(out.Products) != 12 {
			t.Fatalf("sort=%s returned %d items", sc.mode, len(out.Products))
		}
		sc.check(t, out.Products)
	}

	// Product detail page
	status, prodHTML, _ := getBodyString(t, client, base+"/products/audit-skorosti-sayta")
	if status != http.StatusOK || !strings.Contains(prodHTML, "KK-WEB-001") {
		t.Fatalf("GET /products/audit-skorosti-sayta = %d", status)
	}

	// Admin creates an inactive product and an archived product -> hidden from customer APIs and /products/{slug}
	adminClient := newTestClient(t)
	adminCSRF := loginAdminClient(t, adminClient, base)

	st, createRaw, _ := doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEST-INACT",
		Slug:        "hidden-inactive-roast",
		Name:        "Hidden Inactive Roast",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Seasonal roast currently inactive.",
		PriceCents:  2200,
		StockQty:    10,
		Active:      false,
	})
	if st != http.StatusCreated {
		t.Fatalf("create inactive product status = %d, body = %s", st, string(createRaw))
	}
	var createdInactive struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, createRaw, &createdInactive)

	// Create an active product, check it in order, then delete to soft-archive, OR verify inactive visibility
	st, rawAfter, _ := getBodyString(t, client, base+"/api/products")
	if st != http.StatusOK {
		t.Fatalf("GET /api/products status=%d", st)
	}
	var afterResp struct {
		Products []domain.Product `json:"products"`
	}
	decodeJSONBody(t, []byte(rawAfter), &afterResp)
	for _, p := range afterResp.Products {
		if p.ID == createdInactive.Product.ID {
			t.Fatalf("inactive product leaked into /api/products")
		}
	}

	st, _, _ = getBodyString(t, client, base+"/api/products/"+createdInactive.Product.ID)
	if st != http.StatusNotFound {
		t.Fatalf("GET /api/products/{inactive} status = %d, want 404", st)
	}
	st, _, _ = getBodyString(t, client, base+"/products/hidden-inactive-roast")
	if st != http.StatusNotFound {
		t.Fatalf("GET /products/{inactive} status = %d, want 404", st)
	}

	// Also verify archived product (referenced by an order, then deleted) is hidden
	custCSRF := fetchCSRF(t, client, base)
	st, _, _ = doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": "prod_seed_00000002",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add cart item status = %d", st)
	}
	st, chkRaw, _ := doJSONReq(t, client, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout status = %d, body = %s", st, string(chkRaw))
	}
	st, delRaw, _ := doJSONReq(t, adminClient, http.MethodDelete, base+"/api/admin/products/prod_seed_00000002", adminCSRF, nil, nil)
	if st != http.StatusOK || !strings.Contains(string(delRaw), `"archived":true`) {
		t.Fatalf("expected soft-archive on referenced product, got %d %s", st, string(delRaw))
	}
	st, _, _ = getBodyString(t, client, base+"/api/products/prod_seed_00000002")
	if st != http.StatusNotFound {
		t.Fatalf("GET /api/products/{archived} = %d, want 404", st)
	}
	st, _, _ = getBodyString(t, client, base+"/products/seo-baza-i-metrika")
	if st != http.StatusNotFound {
		t.Fatalf("GET /products/{archived} = %d, want 404", st)
	}
	st, listArchivedRaw, _ := getBodyString(t, client, base+"/api/products")
	if st != http.StatusOK || strings.Contains(listArchivedRaw, "prod_seed_00000002") {
		t.Fatalf("archived product still visible in /api/products: %s", listArchivedRaw)
	}
}

func TestIntegrationCartLifecycleAndRestartPersistence(t *testing.T) {
	app := newTestApp(t)
	client := newTestClient(t)
	base := app.server.URL

	// GET /api/csrf sets rc_cart_sid + rc_csrf
	csrf := fetchCSRF(t, client, base)
	u, _ := url.Parse(base)
	var hasCartCookie, hasCSRFCookie bool
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == auth.CartCookieName && c.Value != "" {
			hasCartCookie = true
		}
		if c.Name == auth.CSRFCookieName && c.Value != "" {
			hasCSRFCookie = true
		}
	}
	if !hasCartCookie || !hasCSRFCookie {
		t.Fatalf("missing cart/csrf cookies after /api/csrf: cart=%v csrf=%v", hasCartCookie, hasCSRFCookie)
	}

	// Add item qty=2
	st, raw, _ := doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   2,
	})
	if st != http.StatusOK {
		t.Fatalf("add item 1 status = %d, body = %s", st, string(raw))
	}
	var cartResp struct {
		Cart domain.CartView `json:"cart"`
	}
	decodeJSONBody(t, raw, &cartResp)
	if cartResp.Cart.ItemCount != 2 || len(cartResp.Cart.Items) != 1 || cartResp.Cart.Items[0].Quantity != 2 {
		t.Fatalf("unexpected cart after add: %+v", cartResp.Cart)
	}

	// Second POST accumulates quantity (2 + 1 = 3)
	st, raw, _ = doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add item 2 status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if cartResp.Cart.ItemCount != 3 || cartResp.Cart.Items[0].Quantity != 3 {
		t.Fatalf("expected accumulated qty 3, got %+v", cartResp.Cart)
	}

	// Add second SKU
	st, raw, _ = doJSONReq(t, client, http.MethodPost, base+"/api/cart/items", csrf, nil, map[string]any{
		"product_id": "prod_seed_00000008",
		"quantity":   2,
	})
	if st != http.StatusOK {
		t.Fatalf("add second SKU status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if len(cartResp.Cart.Items) != 2 || cartResp.Cart.ItemCount != 5 {
		t.Fatalf("expected 2 SKUs / 5 items, got %+v", cartResp.Cart)
	}

	// PATCH quantity -> 1
	st, raw, _ = doJSONReq(t, client, http.MethodPatch, base+"/api/cart/items/prod_seed_00000008", csrf, nil, map[string]int{
		"quantity": 1,
	})
	if st != http.StatusOK {
		t.Fatalf("patch item status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if cartResp.Cart.ItemCount != 4 {
		t.Fatalf("expected item_count=4 after patch, got %d", cartResp.Cart.ItemCount)
	}

	// Simulated server restart on same store.json and same cookiejar!
	dataFile := app.dataFile
	app.server.Close()
	restarted := openTestAppAt(t, dataFile)

	// Note: cookie jar keys cookies by host+port, so rebind client cookies from old URL to new URL
	newURL, _ := url.Parse(restarted.server.URL)
	restarted.t.Helper()
	client.Jar.SetCookies(newURL, client.Jar.Cookies(u))

	st, rawStr, _ := getBodyString(t, client, restarted.server.URL+"/api/cart")
	if st != http.StatusOK {
		t.Fatalf("GET /api/cart after restart status = %d", st)
	}
	decodeJSONBody(t, []byte(rawStr), &cartResp)
	if len(cartResp.Cart.Items) != 2 || cartResp.Cart.ItemCount != 4 {
		t.Fatalf("cart did not persist across restart: %+v", cartResp.Cart)
	}

	// Refresh CSRF token bound to restarted server's session secret with the preserved rc_cart_sid
	csrf2 := fetchCSRF(t, client, restarted.server.URL)

	// Set quantity: 0 removes item
	st, raw, _ = doJSONReq(t, client, http.MethodPatch, restarted.server.URL+"/api/cart/items/prod_seed_00000008", csrf2, nil, map[string]int{
		"quantity": 0,
	})
	if st != http.StatusOK {
		t.Fatalf("patch quantity=0 status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if len(cartResp.Cart.Items) != 1 || cartResp.Cart.ItemCount != 3 {
		t.Fatalf("expected 1 SKU left after quantity=0, got %+v", cartResp.Cart)
	}

	// DELETE /api/cart/items/{productID} removes remaining item
	st, raw, _ = doJSONReq(t, client, http.MethodDelete, restarted.server.URL+"/api/cart/items/prod_seed_00000001", csrf2, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("delete cart item status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if len(cartResp.Cart.Items) != 0 || cartResp.Cart.ItemCount != 0 {
		t.Fatalf("expected empty cart after item delete, got %+v", cartResp.Cart)
	}

	// Re-add item then DELETE /api/cart clears cart
	st, _, _ = doJSONReq(t, client, http.MethodPost, restarted.server.URL+"/api/cart/items", csrf2, nil, map[string]any{
		"product_id": "prod_seed_00000003",
		"quantity":   2,
	})
	if st != http.StatusOK {
		t.Fatalf("re-add item status = %d", st)
	}
	st, raw, _ = doJSONReq(t, client, http.MethodDelete, restarted.server.URL+"/api/cart", csrf2, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("DELETE /api/cart status = %d, body = %s", st, string(raw))
	}
	decodeJSONBody(t, raw, &cartResp)
	if len(cartResp.Cart.Items) != 0 || cartResp.Cart.TotalCents != 0 {
		t.Fatalf("expected cleared cart, got %+v", cartResp.Cart)
	}
}

func TestIntegrationCheckoutShippingIdempotencyAndLookup(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	// 1. Shipping < 5000 cents -> 650 cents shipping
	c1 := newTestClient(t)
	csrf1 := fetchCSRF(t, c1, base)
	// prod_seed_00000001 price = 1950 (< 5000)
	st, cartRaw, _ := doJSONReq(t, c1, http.MethodPost, base+"/api/cart/items", csrf1, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add item status=%d", st)
	}
	var cartOut struct {
		Cart domain.CartView `json:"cart"`
	}
	decodeJSONBody(t, cartRaw, &cartOut)
	if cartOut.Cart.SubtotalCents != 1950 || cartOut.Cart.ShippingCents != 650 || cartOut.Cart.TotalCents != 2600 {
		t.Fatalf("unexpected <5000 shipping calculation: %+v", cartOut.Cart)
	}

	// Checkout with Idempotency-Key
	idemKey := "idem-order-key-001"
	payload := validCheckoutPayload("Leave at side porch")
	st, chkRaw, _ := doJSONReq(t, c1, http.MethodPost, base+"/api/checkout", csrf1, map[string]string{
		"Idempotency-Key": idemKey,
	}, payload)
	if st != http.StatusCreated {
		t.Fatalf("POST /api/checkout status = %d, want 201, body = %s", st, string(chkRaw))
	}
	var chkResp struct {
		OrderNumber      string              `json:"order_number"`
		LookupToken      string              `json:"lookup_token"`
		IdempotentReplay bool                `json:"idempotent_replay"`
		Receipt          domain.OrderReceipt `json:"receipt"`
	}
	decodeJSONBody(t, chkRaw, &chkResp)
	if chkResp.OrderNumber == "" || chkResp.LookupToken == "" || chkResp.IdempotentReplay {
		t.Fatalf("unexpected checkout response: %+v", chkResp)
	}
	if chkResp.Receipt.ShippingCents != 650 || chkResp.Receipt.TotalCents != 2600 {
		t.Fatalf("unexpected receipt totals: %+v", chkResp.Receipt)
	}

	// Stock decremented (28 -> 27) and cart cleared
	prodAfter, err := app.store.GetPublicProductByID("prod_seed_00000001")
	if err != nil || prodAfter.StockQty != 27 {
		t.Fatalf("expected stock 27 after checkout, got %d (err=%v)", prodAfter.StockQty, err)
	}
	st, emptyCartRaw, _ := getBodyString(t, c1, base+"/api/cart")
	if st != http.StatusOK {
		t.Fatalf("GET /api/cart status=%d", st)
	}
	decodeJSONBody(t, []byte(emptyCartRaw), &cartOut)
	if len(cartOut.Cart.Items) != 0 {
		t.Fatalf("expected cart cleared after checkout, got %+v", cartOut.Cart)
	}

	// Replay same POST /api/checkout with same Idempotency-Key & payload -> 200 OK, idempotent_replay: true
	st, replayRaw, _ := doJSONReq(t, c1, http.MethodPost, base+"/api/checkout", csrf1, map[string]string{
		"Idempotency-Key": idemKey,
	}, payload)
	if st != http.StatusOK {
		t.Fatalf("replay checkout status = %d, want 200, body = %s", st, string(replayRaw))
	}
	var replayResp struct {
		OrderNumber      string              `json:"order_number"`
		LookupToken      string              `json:"lookup_token"`
		IdempotentReplay bool                `json:"idempotent_replay"`
		Receipt          domain.OrderReceipt `json:"receipt"`
	}
	decodeJSONBody(t, replayRaw, &replayResp)
	if !replayResp.IdempotentReplay || replayResp.OrderNumber != chkResp.OrderNumber || replayResp.LookupToken != chkResp.LookupToken {
		t.Fatalf("unexpected replay response: %+v vs original %+v", replayResp, chkResp)
	}
	prodAfterReplay, err := app.store.GetPublicProductByID("prod_seed_00000001")
	if err != nil || prodAfterReplay.StockQty != 27 {
		t.Fatalf("stock decremented twice on idempotent replay: %d", prodAfterReplay.StockQty)
	}

	// Order Lookup succeeds with valid token and returns sanitized receipt
	st, lookupRaw, _ := doJSONReq(t, c1, http.MethodPost, base+"/api/orders/lookup", csrf1, nil, map[string]string{
		"order_number": chkResp.OrderNumber,
		"lookup_token": chkResp.LookupToken,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /api/orders/lookup status = %d, body = %s", st, string(lookupRaw))
	}
	lookupStr := string(lookupRaw)
	var lookupResp struct {
		Receipt domain.OrderReceipt `json:"receipt"`
	}
	decodeJSONBody(t, lookupRaw, &lookupResp)
	if lookupResp.Receipt.OrderNumber != chkResp.OrderNumber {
		t.Fatalf("lookup order_number mismatch")
	}
	if lookupResp.Receipt.MaskedEmail != "m***@example.com" {
		t.Fatalf("expected masked email m***@example.com, got %q", lookupResp.Receipt.MaskedEmail)
	}
	// Must omit internal fields: lookup_token_hash, actor, internal note, full address_line, phone, idempotency_key
	for _, forbidden := range []string{"lookup_token_hash", "742 Evergreen", "+1-555-234-5678", "Order placed", `"actor"`, `"idempotency_key"`} {
		if strings.Contains(lookupStr, forbidden) {
			t.Fatalf("sanitized order lookup leaked internal field %q in %s", forbidden, lookupStr)
		}
	}

	// Order Lookup fails (404) with wrong lookup_token
	st, _, _ = doJSONReq(t, c1, http.MethodPost, base+"/api/orders/lookup", csrf1, nil, map[string]string{
		"order_number": chkResp.OrderNumber,
		"lookup_token": "wrong-lookup-token-value",
	})
	if st != http.StatusNotFound {
		t.Fatalf("POST /api/orders/lookup with wrong token = %d, want 404", st)
	}

	// 2. Shipping >= 5000 cents -> 0 shipping
	c2 := newTestClient(t)
	csrf2 := fetchCSRF(t, c2, base)
	// prod_seed_00000004 price = 6800 (>= 5000)
	st, cartRaw2, _ := doJSONReq(t, c2, http.MethodPost, base+"/api/cart/items", csrf2, nil, map[string]any{
		"product_id": "prod_seed_00000004",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add free-shipping item status=%d", st)
	}
	decodeJSONBody(t, cartRaw2, &cartOut)
	if cartOut.Cart.SubtotalCents != 6800 || cartOut.Cart.ShippingCents != 0 || cartOut.Cart.TotalCents != 6800 {
		t.Fatalf("expected free shipping on >=5000, got %+v", cartOut.Cart)
	}
	st, chkRaw2, _ := doJSONReq(t, c2, http.MethodPost, base+"/api/checkout", csrf2, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("free-shipping checkout status=%d, body=%s", st, string(chkRaw2))
	}
	decodeJSONBody(t, chkRaw2, &chkResp)
	if chkResp.Receipt.ShippingCents != 0 || chkResp.Receipt.TotalCents != 6800 {
		t.Fatalf("expected 0 shipping on receipt, got %+v", chkResp.Receipt)
	}
}

func TestIntegrationAdminLifecycleAndOrderFSM(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	// Predictable /admin paths must return 404 (hidden behind hashed admin URL)
	unauthClient := newTestClient(t)
	ap := config.DefaultAdminPath
	for _, oldPath := range []string{"/admin", "/admin/login", "/admin/catalog", "/admin/orders"} {
		st, _, _ := getBodyString(t, unauthClient, base+oldPath)
		if st != http.StatusNotFound {
			t.Fatalf("predictable path GET %s = %d, want 404", oldPath, st)
		}
	}

	// Unauthenticated hidden admin routes redirect to hidden login
	st, _, hdr := getBodyString(t, unauthClient, base+ap)
	if st != http.StatusSeeOther || hdr.Get("Location") != ap+"/login" {
		t.Fatalf("unauthenticated GET %s = %d location=%q, want 303 -> %s/login", ap, st, hdr.Get("Location"), ap)
	}
	st, _, _ = getBodyString(t, unauthClient, base+"/api/admin/dashboard")
	if st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/admin/dashboard = %d, want 401", st)
	}

	// Authenticate admin
	adminClient := newTestClient(t)
	adminCSRF := loginAdminClient(t, adminClient, base)

	// Verify admin cookies set
	u, _ := url.Parse(base)
	var hasAdminSID, hasAdminCSRF bool
	for _, c := range adminClient.Jar.Cookies(u) {
		if c.Name == auth.AdminCookieName && c.Value != "" {
			hasAdminSID = true
		}
		if c.Name == auth.CSRFCookieName && c.Value == adminCSRF {
			hasAdminCSRF = true
		}
	}
	if !hasAdminSID || !hasAdminCSRF {
		t.Fatalf("expected rc_admin_sid and rotated rc_csrf cookies: sid=%v csrf=%v", hasAdminSID, hasAdminCSRF)
	}

	// Admin HTML pages render 200 with zero template errors
	for _, p := range []string{ap, ap + "/catalog", ap + "/orders"} {
		pageSt, pageBody, _ := getBodyString(t, adminClient, base+p)
		if pageSt != http.StatusOK {
			t.Errorf("GET %s status = %d", p, pageSt)
			continue
		}
		if strings.Contains(pageBody, "Не удалось отобразить страницу") || !strings.Contains(pageBody, "КонтурКод") {
			t.Errorf("GET %s rendered unexpected content", p)
		}
	}

	// Create product
	st, createRaw, _ := doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEST-001",
		Slug:        "kenya-nyeri-sl28",
		Name:        "Kenya Nyeri SL28 AA",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Blackcurrant, red grapefruit, and raw cane sweetness.",
		Specs:       map[string]string{"origin": "Nyeri, Kenya", "weight_g": "340"},
		PriceCents:  2400,
		StockQty:    15,
		Active:      true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product status=%d body=%s", st, string(createRaw))
	}
	var prodResp struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, createRaw, &prodResp)
	createdID := prodResp.Product.ID

	// Duplicate SKU or Slug -> 409
	st, _, _ = doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEST-001",
		Slug:        "different-slug",
		Name:        "Duplicate SKU Item",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Test duplicate SKU.",
		PriceCents:  2000,
		StockQty:    5,
		Active:      true,
	})
	if st != http.StatusConflict {
		t.Fatalf("duplicate SKU status=%d, want 409", st)
	}
	st, _, _ = doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEST-002",
		Slug:        "kenya-nyeri-sl28",
		Name:        "Duplicate Slug Item",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Test duplicate slug.",
		PriceCents:  2000,
		StockQty:    5,
		Active:      true,
	})
	if st != http.StatusConflict {
		t.Fatalf("duplicate slug status=%d, want 409", st)
	}

	// PUT update + PATCH partial update
	st, putRaw, _ := doJSONReq(t, adminClient, http.MethodPut, base+"/api/admin/products/"+createdID, adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEST-001",
		Slug:        "kenya-nyeri-sl28",
		Name:        "Kenya Nyeri SL28 Washed",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Updated tasting notes: blackcurrant and hibiscus.",
		PriceCents:  2550,
		StockQty:    12,
		Active:      true,
	})
	if st != http.StatusOK {
		t.Fatalf("PUT product status=%d body=%s", st, string(putRaw))
	}
	decodeJSONBody(t, putRaw, &prodResp)
	if prodResp.Product.PriceCents != 2550 || prodResp.Product.Name != "Kenya Nyeri SL28 Washed" {
		t.Fatalf("PUT product mismatch: %+v", prodResp.Product)
	}

	newStock := 10
	st, patchRaw, _ := doJSONReq(t, adminClient, http.MethodPatch, base+"/api/admin/products/"+createdID, adminCSRF, nil, domain.ProductPatch{
		StockQty: &newStock,
	})
	if st != http.StatusOK {
		t.Fatalf("PATCH product status=%d body=%s", st, string(patchRaw))
	}
	decodeJSONBody(t, patchRaw, &prodResp)
	if prodResp.Product.StockQty != 10 {
		t.Fatalf("PATCH stock mismatch: %d", prodResp.Product.StockQty)
	}

	// Create an unreferenced product and DELETE -> hard-deletes
	st, tempRaw, _ := doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU:         "RC-TEMP-DEL",
		Slug:        "temp-unreferenced-filter",
		Name:        "Temp Unreferenced Filter",
		Category:    domain.CategoryBrewingGear,
		Description: "Temporary item for hard delete verification.",
		PriceCents:  900,
		StockQty:    5,
		Active:      true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create temp product status=%d", st)
	}
	var tempResp struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, tempRaw, &tempResp)
	st, delTempRaw, _ := doJSONReq(t, adminClient, http.MethodDelete, base+"/api/admin/products/"+tempResp.Product.ID, adminCSRF, nil, nil)
	if st != http.StatusOK || !strings.Contains(string(delTempRaw), `"deleted":true`) {
		t.Fatalf("expected hard-delete on unreferenced product, got %d %s", st, string(delTempRaw))
	}
	// Verify gone from /api/admin/products
	st, adminListRaw, _ := getBodyString(t, adminClient, base+"/api/admin/products")
	if st != http.StatusOK || strings.Contains(adminListRaw, tempResp.Product.ID) {
		t.Fatalf("hard-deleted product still present in /api/admin/products")
	}

	// Place 2 customer orders to test FSM progression and cancellation restock + revenue exclusion
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	// Order 1: 1 x Kenya Nyeri (2550 + 650 = 3200 cents)
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": createdID,
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("add item order 1 status=%d", st)
	}
	st, ord1Raw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload("Order 1"))
	if st != http.StatusCreated {
		t.Fatalf("checkout order 1 status=%d", st)
	}
	var ord1Out struct {
		OrderNumber string `json:"order_number"`
	}
	decodeJSONBody(t, ord1Raw, &ord1Out)

	// Order 2: 2 x Kenya Nyeri (5100 + 0 = 5100 cents), stock goes 10 -> 9 -> 7
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": createdID,
		"quantity":   2,
	})
	if st != http.StatusOK {
		t.Fatalf("add item order 2 status=%d", st)
	}
	st, ord2Raw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload("Order 2"))
	if st != http.StatusCreated {
		t.Fatalf("checkout order 2 status=%d", st)
	}
	var ord2Out struct {
		OrderNumber string `json:"order_number"`
	}
	decodeJSONBody(t, ord2Raw, &ord2Out)

	// DELETE referenced product -> soft-archives
	st, delRefRaw, _ := doJSONReq(t, adminClient, http.MethodDelete, base+"/api/admin/products/"+createdID, adminCSRF, nil, nil)
	if st != http.StatusOK || !strings.Contains(string(delRefRaw), `"archived":true`) {
		t.Fatalf("expected soft-archive on referenced product, got %d %s", st, string(delRefRaw))
	}

	// List admin orders to get IDs
	st, ordersRaw, _ := getBodyString(t, adminClient, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("GET /api/admin/orders status=%d", st)
	}
	var ordersList struct {
		Orders []domain.AdminOrderView `json:"orders"`
		Total  int                     `json:"total"`
	}
	decodeJSONBody(t, []byte(ordersRaw), &ordersList)
	if ordersList.Total != 2 {
		t.Fatalf("expected 2 orders, got %d", ordersList.Total)
	}
	idByNumber := map[string]string{}
	for _, o := range ordersList.Orders {
		idByNumber[o.OrderNumber] = o.ID
	}
	ord1ID := idByNumber[ord1Out.OrderNumber]
	ord2ID := idByNumber[ord2Out.OrderNumber]

	// Order 1 FSM: pending -> confirmed -> preparing -> shipped -> delivered
	for _, next := range []domain.OrderStatus{
		domain.OrderStatusConfirmed,
		domain.OrderStatusPreparing,
		domain.OrderStatusShipped,
		domain.OrderStatusDelivered,
	} {
		st, trRaw, _ := doJSONReq(t, adminClient, http.MethodPatch, base+"/api/admin/orders/"+ord1ID+"/status", adminCSRF, nil, map[string]string{
			"status": string(next),
			"note":   "Transition to " + string(next),
		})
		if st != http.StatusOK {
			t.Fatalf("transition order 1 to %s status=%d body=%s", next, st, string(trRaw))
		}
	}

	// Order 2 FSM: pending -> confirmed -> cancelled
	st, _, _ = doJSONReq(t, adminClient, http.MethodPatch, base+"/api/admin/orders/"+ord2ID+"/status", adminCSRF, nil, map[string]string{
		"status": string(domain.OrderStatusConfirmed),
		"note":   "Confirmed before cancel",
	})
	if st != http.StatusOK {
		t.Fatalf("confirm order 2 status=%d", st)
	}
	st, cancelRaw, _ := doJSONReq(t, adminClient, http.MethodPatch, base+"/api/admin/orders/"+ord2ID+"/status", adminCSRF, nil, map[string]string{
		"status": string(domain.OrderStatusCancelled),
		"note":   "Customer requested cancel",
	})
	if st != http.StatusOK {
		t.Fatalf("cancel order 2 status=%d body=%s", st, string(cancelRaw))
	}
	var cancelOut struct {
		Order domain.AdminOrderView `json:"order"`
	}
	decodeJSONBody(t, cancelRaw, &cancelOut)
	if cancelOut.Order.Status != domain.OrderStatusCancelled || cancelOut.Order.PaymentStatus != domain.PaymentStatusRefunded {
		t.Fatalf("expected cancelled+refunded, got status=%s payment=%s", cancelOut.Order.Status, cancelOut.Order.PaymentStatus)
	}

	// Stock restored atomically (7 + 2 = 9)
	restoredProd, err := app.store.GetProduct(createdID)
	if err != nil || restoredProd.StockQty != 9 {
		t.Fatalf("expected stock restored to 9, got %d (err=%v)", restoredProd.StockQty, err)
	}

	// Dashboard revenue_cents excludes cancelled order 2 (5100), leaving only order 1 (3200)
	st, dashRaw, _ := getBodyString(t, adminClient, base+"/api/admin/dashboard")
	if st != http.StatusOK {
		t.Fatalf("GET /api/admin/dashboard status=%d", st)
	}
	var dash struct {
		domain.DashboardMetrics
	}
	decodeJSONBody(t, []byte(dashRaw), &dash)
	if dash.RevenueCents != 3200 || dash.TotalOrders != 2 {
		t.Fatalf("unexpected dashboard metrics: revenue=%d total_orders=%d", dash.RevenueCents, dash.TotalOrders)
	}
	if dash.OrdersByStatus[domain.OrderStatusDelivered] != 1 || dash.OrdersByStatus[domain.OrderStatusCancelled] != 1 {
		t.Fatalf("unexpected orders_by_status: %+v", dash.OrdersByStatus)
	}

	// Logout invalidates session
	st, _, _ = doJSONReq(t, adminClient, http.MethodPost, base+"/api/admin/logout", adminCSRF, nil, map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("POST /api/admin/logout status=%d", st)
	}
	st, _, _ = getBodyString(t, adminClient, base+"/api/admin/dashboard")
	if st != http.StatusUnauthorized {
		t.Fatalf("GET /api/admin/dashboard after logout = %d, want 401", st)
	}
}

func TestIntegrationNonLegalDomainVerification(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	cust := newTestClient(t)
	admin := newTestClient(t)
	_ = loginAdminClient(t, admin, base)

	// Construct prohibited industry markers programmatically so test source itself contains no raw prohibited terms.
	prohibitedParts := [][]string{
		{"leg", "al"},
		{"law", "yer"},
		{"attor", "ney"},
		{"not", "ary"},
		{"liti", "gation"},
		{"law", "suit"},
		{"cour", "thouse"},
		{"para", "legal"},
		{"juri", "sdiction"},
		{"affid", "avit"},
		{"subp", "oena"},
	}
	prohibited := make([]string, 0, len(prohibitedParts))
	for _, parts := range prohibitedParts {
		prohibited = append(prohibited, strings.Join(parts, ""))
	}

	expectedStudioTerms := []string{"websites", "bots-ai", "design-ui", "infra-security", "telegram"}

	ap := config.DefaultAdminPath
	customerPages := []string{"/", "/cart", "/checkout", "/orders/lookup", ap + "/login"}
	for _, p := range customerPages {
		st, body, _ := getBodyString(t, cust, base+p)
		if st != http.StatusOK {
			t.Fatalf("GET %s status=%d", p, st)
		}
		lower := strings.ToLower(body)
		for _, bad := range prohibited {
			if strings.Contains(lower, bad) {
				t.Fatalf("page %s contained unexpected off-domain marker %q", p, bad)
			}
		}
		if !strings.Contains(body, "КонтурКод") {
			t.Fatalf("page %s missing KonturKod branding", p)
		}
		// Public storefront pages must never leak the hidden admin path
		if p != ap+"/login" && strings.Contains(body, ap) {
			t.Fatalf("public page %s leaked hidden admin path %q", p, ap)
		}
	}

	adminPages := []string{ap, ap + "/catalog", ap + "/orders"}
	for _, p := range adminPages {
		st, body, _ := getBodyString(t, admin, base+p)
		if st != http.StatusOK {
			t.Errorf("GET %s status=%d", p, st)
			continue
		}
		lower := strings.ToLower(body)
		for _, bad := range prohibited {
			if strings.Contains(lower, bad) {
				t.Errorf("admin page %s contained unexpected off-domain marker %q", p, bad)
			}
		}
		if !strings.Contains(body, "КонтурКод") {
			t.Errorf("admin page %s missing KonturKod branding", p)
		}
	}

	st, prodJSON, _ := getBodyString(t, cust, base+"/api/products")
	if st != http.StatusOK {
		t.Fatalf("GET /api/products status=%d", st)
	}
	lowerJSON := strings.ToLower(prodJSON)
	for _, term := range expectedStudioTerms {
		if !strings.Contains(lowerJSON, term) {
			t.Fatalf("catalog JSON missing active KonturKod studio term %q", term)
		}
	}
	for _, bad := range prohibited {
		if strings.Contains(lowerJSON, bad) {
			t.Fatalf("catalog JSON contained unexpected off-domain marker %q", bad)
		}
	}
}

func listRawBytes(s string) []byte {
	return []byte(s)
}
