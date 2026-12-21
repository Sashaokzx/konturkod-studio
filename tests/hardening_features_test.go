package tests

import (
	"encoding/base32"
	"net/http"
	"strings"
	"testing"
	"time"

	"roastcraft/internal/auth"
)

func TestHardeningAdminTOTPAndReplayProtection(t *testing.T) {
	rawSecret := []byte("12345678901234567890")
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)

	v, err := auth.NewTOTPVerifier(b32)
	if err != nil {
		t.Fatalf("NewTOTPVerifier failed: %v", err)
	}

	now := time.Unix(1_700_000_100, 0).UTC()
	code := auth.GenerateTOTPAt(rawSecret, now)

	if v.Verify("000000", now) && code != "000000" {
		t.Fatal("invalid TOTP code was accepted")
	}
	if !v.Verify(code, now) {
		t.Fatalf("valid TOTP code %s rejected", code)
	}
	if v.Verify(code, now) {
		t.Fatal("replayed TOTP code in same step was accepted")
	}
}

func TestHardeningPublicJSNoAdminLeakAndCustomCardImages(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL
	client := newTestClient(t)

	// 1. Public app.js must not mention /api/admin/ endpoints
	st, jsBody, _ := getBodyString(t, client, base+"/static/app.js")
	if st != http.StatusOK {
		t.Fatalf("GET /static/app.js status=%d", st)
	}
	if strings.Contains(jsBody, "/api/admin/") {
		t.Fatal("public app.js leaked /api/admin/ endpoint")
	}

	// 2. All 12 seeded products must have serving custom card JPEG artwork
	prods := app.store.ListAllProducts()
	if len(prods) != 12 {
		t.Fatalf("expected 12 seeded products, got %d", len(prods))
	}
	for _, p := range prods {
		imgURL := base + "/static/cards/" + p.Slug + ".jpg"
		resp, err := client.Get(imgURL)
		if err != nil {
			t.Fatalf("GET %s failed: %v", imgURL, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d, want 200", imgURL, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "image/jpeg") {
			t.Fatalf("GET %s Content-Type=%q, want image/jpeg", imgURL, ct)
		}
	}
}

func TestHardeningAdminTestOrderAndLogoutAll(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin1 := newTestClient(t)
	csrf1 := loginAdminClient(t, admin1, base)

	admin2 := newTestClient(t)
	_ = loginAdminClient(t, admin2, base)

	// Create test order from admin
	st, raw, _ := doJSONReq(t, admin1, http.MethodPost, base+"/api/admin/orders/test", csrf1, nil, map[string]any{})
	if st != http.StatusCreated {
		t.Fatalf("POST /api/admin/orders/test = %d body=%s", st, string(raw))
	}
	var created struct {
		OrderNumber string `json:"order_number"`
		LookupToken string `json:"lookup_token"`
	}
	decodeJSONBody(t, raw, &created)
	if created.OrderNumber == "" || created.LookupToken == "" {
		t.Fatalf("expected order_number and lookup_token, got %+v", created)
	}

	// Customer tracker can immediately look up the admin-created test order
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	st, lookupRaw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/orders/lookup", custCSRF, nil, map[string]any{
		"order_number": created.OrderNumber,
		"lookup_token": created.LookupToken,
	})
	if st != http.StatusOK || !strings.Contains(string(lookupRaw), created.OrderNumber) {
		t.Fatalf("lookup of admin test order failed: %d %s", st, string(lookupRaw))
	}

	// Logout-all revokes BOTH admin1 and admin2 sessions
	st, outRaw, _ := doJSONReq(t, admin1, http.MethodPost, base+"/api/admin/logout-all", csrf1, nil, map[string]any{})
	if st != http.StatusOK || !strings.Contains(string(outRaw), `"revoked_sessions":2`) {
		t.Fatalf("POST /api/admin/logout-all = %d body=%s", st, string(outRaw))
	}

	st, _, _ = getBodyString(t, admin2, base+"/api/admin/dashboard")
	if st != http.StatusUnauthorized {
		t.Fatalf("second admin session survived logout-all: status=%d, want 401", st)
	}
}
