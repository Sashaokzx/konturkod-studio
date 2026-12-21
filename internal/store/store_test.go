package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"roastcraft/internal/config"
	"roastcraft/internal/domain"
)

func envLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func sampleCheckoutReq() domain.CheckoutRequest {
	return domain.CheckoutRequest{
		FullName:       "Maya Lin",
		Email:          "maya@roastcraft.example",
		Phone:          "+1 503-555-0142",
		AddressLine:    "742 Evergreen Terrace",
		City:           "Portland",
		PostalCode:     "97205",
		Notes:          "Leave at porch",
		CardholderName: "Maya Lin",
		PaymentMethod:  domain.PaymentMethodCardSim,
		CardLast4:      "4242",
		PaymentToken:   "tok_sim_123",
	}
}

func TestConfigLoadFailClosedRules(t *testing.T) {
	t.Run("development generates CSPRNG password and secret when unset", func(t *testing.T) {
		cfg, err := config.LoadFromLookup(envLookup(map[string]string{}))
		if err != nil {
			t.Fatalf("expected dev config to succeed, got: %v", err)
		}
		if cfg.Env != config.EnvDevelopment {
			t.Fatalf("expected development env, got %q", cfg.Env)
		}
		if len(cfg.DevGeneratedAdminPassword) != config.DevGenPassLen {
			t.Fatalf("expected 20-char dev password, got len %d", len(cfg.DevGeneratedAdminPassword))
		}
		if cfg.AdminPassword != cfg.DevGeneratedAdminPassword {
			t.Fatal("AdminPassword should match DevGeneratedAdminPassword")
		}
		if len(cfg.SessionSecret) < config.MinSecretBytes {
			t.Fatalf("expected >= 32-byte session secret, got %d", len(cfg.SessionSecret))
		}
		var zeroKey [32]byte
		if cfg.SealKey == zeroKey {
			t.Fatal("expected non-zero SealKey derived from SessionSecret")
		}
		if cfg.CookieSecure {
			t.Fatal("expected CookieSecure=false by default in development")
		}
	})

	t.Run("production fails when password and hash both unset", func(t *testing.T) {
		_, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":            "production",
			"ROASTCRAFT_SESSION_SECRET": strings.Repeat("a", 32),
		}))
		if err == nil {
			t.Fatal("expected error when production admin password & hash unset")
		}
	})

	t.Run("production fails when password shorter than 12 chars", func(t *testing.T) {
		_, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":            "production",
			"ROASTCRAFT_ADMIN_PASSWORD": "shortpass11",
			"ROASTCRAFT_SESSION_SECRET": strings.Repeat("a", 32),
		}))
		if err == nil {
			t.Fatal("expected error when production password < 12 chars")
		}
	})

	t.Run("production fails when session secret unset or weak", func(t *testing.T) {
		_, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":            "production",
			"ROASTCRAFT_ADMIN_PASSWORD": "StrongPassword!2026",
		}))
		if err == nil {
			t.Fatal("expected error when production session secret unset")
		}
		_, err = config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":            "production",
			"ROASTCRAFT_ADMIN_PASSWORD": "StrongPassword!2026",
			"ROASTCRAFT_SESSION_SECRET": "too-short-secret",
		}))
		if err == nil {
			t.Fatal("expected error when production session secret < 32 bytes")
		}
	})

	t.Run("production fails when PBKDF2 iters below 600000", func(t *testing.T) {
		_, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":            "production",
			"ROASTCRAFT_ADMIN_PASSWORD": "StrongPassword!2026",
			"ROASTCRAFT_SESSION_SECRET": strings.Repeat("b", 32),
			"ROASTCRAFT_PBKDF2_ITERS":   "100000",
		}))
		if err == nil {
			t.Fatal("expected error when production PBKDF2 iters < 600000")
		}
	})

	t.Run("production fails when ADMIN_PASSWORD_HASH has weak iterations or bad format", func(t *testing.T) {
		_, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":                 "production",
			"ROASTCRAFT_ADMIN_PASSWORD_HASH": "$pbkdf2-sha256$i=10000$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
			"ROASTCRAFT_SESSION_SECRET":      strings.Repeat("x", 48),
		}))
		if err == nil {
			t.Fatal("expected error when production hash iteration count < 600000")
		}
		_, err = config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":                 "production",
			"ROASTCRAFT_ADMIN_PASSWORD_HASH": "not-a-phc-hash",
			"ROASTCRAFT_SESSION_SECRET":      strings.Repeat("x", 48),
		}))
		if err == nil {
			t.Fatal("expected error on malformed production password hash")
		}
	})

	t.Run("production succeeds with valid hash and secret", func(t *testing.T) {
		cfg, err := config.LoadFromLookup(envLookup(map[string]string{
			"ROASTCRAFT_ENV":                 "production",
			"ROASTCRAFT_ADMIN_PASSWORD_HASH": "$pbkdf2-sha256$i=600000$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
			"ROASTCRAFT_SESSION_SECRET":      strings.Repeat("x", 48),
		}))
		if err != nil {
			t.Fatalf("expected valid production config, got: %v", err)
		}
		if !cfg.CookieSecure || !cfg.IsProduction() {
			t.Fatal("expected CookieSecure=true and IsProduction=true")
		}
		if cfg.DevGeneratedAdminPassword != "" {
			t.Fatal("production must never generate dev password")
		}
	})
}

func TestDomainValidationAndArithmetic(t *testing.T) {
	if _, err := domain.SafeMul(math.MaxInt64, 2); !errors.Is(err, domain.ErrArithmeticOverflow) {
		t.Fatalf("expected ErrArithmeticOverflow from SafeMul, got %v", err)
	}
	if _, err := domain.SafeAdd(math.MaxInt64, 1); !errors.Is(err, domain.ErrArithmeticOverflow) {
		t.Fatalf("expected ErrArithmeticOverflow from SafeAdd, got %v", err)
	}

	if got := domain.ComputeShippingCents(0); got != 0 {
		t.Fatalf("empty cart shipping expected 0, got %d", got)
	}
	if got := domain.ComputeShippingCents(4999); got != 650 {
		t.Fatalf("sub-threshold shipping expected 650, got %d", got)
	}
	if got := domain.ComputeShippingCents(5000); got != 0 {
		t.Fatalf("threshold shipping expected 0, got %d", got)
	}

	if err := domain.ValidateIdempotencyKey("idem-key_01:abc.xyz"); err != nil {
		t.Fatalf("valid idempotency key rejected: %v", err)
	}
	if err := domain.ValidateIdempotencyKey("bad key with spaces"); !errors.Is(err, domain.ErrInvalidIdempotencyKey) {
		t.Fatalf("expected ErrInvalidIdempotencyKey, got %v", err)
	}

	badReq := sampleCheckoutReq()
	badReq.FullName = "Maya\x00Lin"
	if _, err := domain.ValidateCheckoutRequest(badReq); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected control char rejection, got %v", err)
	}

	walletReq := sampleCheckoutReq()
	walletReq.PaymentMethod = domain.PaymentMethodWalletSim
	walletReq.CardLast4 = "1234"
	if _, err := domain.ValidateCheckoutRequest(walletReq); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected card_last4 rejection for wallet_sim, got %v", err)
	}

	if masked := domain.MaskEmail("alice@example.com"); masked != "a***@example.com" {
		t.Fatalf("unexpected masked email: %q", masked)
	}
}

func TestSeedCatalogAndFiltering(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	all := st.ListPublicProducts(domain.ProductFilter{})
	if len(all) != 12 {
		t.Fatalf("expected 12 seeded products, got %d", len(all))
	}

	cats := make(map[string]int)
	for _, p := range all {
		cats[p.Category]++
	}
	for _, required := range domain.ValidCategories() {
		if cats[required] == 0 {
			t.Fatalf("expected seeded product in category %q", required)
		}
	}

	grinders := st.ListPublicProducts(domain.ProductFilter{Category: domain.CategoryGrinders})
	if len(grinders) != 3 {
		t.Fatalf("expected 3 design-ui items, got %d", len(grinders))
	}

	sortedAsc := st.ListPublicProducts(domain.ProductFilter{Sort: "price_asc"})
	for i := 1; i < len(sortedAsc); i++ {
		if sortedAsc[i].PriceCents < sortedAsc[i-1].PriceCents {
			t.Fatalf("price_asc out of order at %d", i)
		}
	}
}

func TestCartAccumulationHydrationAndEmptyPruning(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "store.json")
	st, err := Open(dataPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	cartID := "cart_hash_user_1"
	// Ethiopia Yirgacheffe Washed ($19.50 = 1950 cents, stock 28)
	view, err := st.AddCartItem(cartID, "prod_seed_00000001", 2)
	if err != nil {
		t.Fatalf("AddCartItem failed: %v", err)
	}
	if view.SubtotalCents != 3900 || view.ShippingCents != 650 || view.TotalCents != 4550 || !view.CheckoutReady {
		t.Fatalf("unexpected cart view: %+v", view)
	}

	// Accumulate 1 more -> 3 * 1950 = 5850 >= 5000 -> free shipping!
	view, err = st.AddCartItem(cartID, "prod_seed_00000001", 1)
	if err != nil {
		t.Fatalf("AddCartItem accumulate failed: %v", err)
	}
	if view.Items[0].Quantity != 3 || view.SubtotalCents != 5850 || view.ShippingCents != 0 || view.TotalCents != 5850 {
		t.Fatalf("unexpected accumulated cart view: %+v", view)
	}

	// Exceeding stock fails with ErrInsufficientStock.
	if _, err := st.AddCartItem(cartID, "prod_seed_00000001", 26); !errors.Is(err, domain.ErrInsufficientStock) {
		t.Fatalf("expected ErrInsufficientStock, got %v", err)
	}

	// Add a second item, then hard-delete it from catalog -> cart hydration stays safe (no panic, CheckoutReady=false).
	unreferenced, err := st.CreateProduct(domain.ProductInput{
		SKU:         "RC-TEMP-001",
		Slug:        "temp-tasting-spoon",
		Name:        "Cupping Spoon Brass",
		Category:    domain.CategoryBrewingGear,
		Description: "Balanced cupping spoon.",
		PriceCents:  1200,
		StockQty:    5,
		Active:      true,
	})
	if err != nil {
		t.Fatalf("CreateProduct failed: %v", err)
	}
	if _, err := st.AddCartItem(cartID, unreferenced.ID, 2); err != nil {
		t.Fatalf("AddCartItem temp failed: %v", err)
	}
	archived, err := st.DeleteProduct(unreferenced.ID)
	if err != nil || archived {
		t.Fatalf("expected hard-delete of unreferenced product, got archived=%v err=%v", archived, err)
	}

	hydrated := st.GetCartView(cartID)
	if hydrated.CheckoutReady {
		t.Fatal("expected CheckoutReady=false when cart contains hard-deleted product")
	}
	foundDeleted := false
	for _, li := range hydrated.Items {
		if li.ProductID == unreferenced.ID {
			foundDeleted = true
			if li.Available || li.UnitPriceCents != 0 || li.LineTotalCents != 0 || li.UnavailableReason != domain.UnavailableReasonProduct {
				t.Fatalf("unexpected deleted line hydration: %+v", li)
			}
		}
	}
	if !foundDeleted {
		t.Fatal("expected deleted product line to remain visible as unavailable in cart view")
	}

	// Checkout must fail cleanly with ErrProductUnavailable and not mutate stock.
	var sealKey [32]byte
	if _, err := st.Checkout(context.Background(), cartID, "idem-unavailable", sampleCheckoutReq(), sealKey); !errors.Is(err, domain.ErrProductUnavailable) {
		t.Fatalf("expected ErrProductUnavailable on checkout, got %v", err)
	}

	// Remove deleted item & deactivate remaining item -> CheckoutReady=false, unavailable.
	if _, err := st.RemoveCartItem(cartID, unreferenced.ID); err != nil {
		t.Fatalf("RemoveCartItem failed: %v", err)
	}
	inactive := false
	if _, err := st.PatchProduct("prod_seed_00000001", domain.ProductPatch{Active: &inactive}); err != nil {
		t.Fatalf("PatchProduct failed: %v", err)
	}
	hydrated = st.GetCartView(cartID)
	if hydrated.CheckoutReady || hydrated.Items[0].Available {
		t.Fatal("expected inactive product in cart to mark CheckoutReady=false")
	}

	// Remove last item -> empty cart is removed from persisted Carts map.
	if _, err := st.SetCartItemQuantity(cartID, "prod_seed_00000001", 0); err != nil {
		t.Fatalf("SetCartItemQuantity(0) failed: %v", err)
	}
	st.mu.RLock()
	_, persistsEmpty := st.state.Carts[cartID]
	st.mu.RUnlock()
	if persistsEmpty {
		t.Fatal("empty cart should not remain persisted in Carts map")
	}
}

func TestCheckoutAtomicityIdempotencyReplayAndLookup(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "store.json")
	st, err := Open(dataPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	var sealKey [32]byte
	sum := sha256.Sum256([]byte("test-seal-key-material"))
	sealKey = sum

	cart1 := "cart_1"
	cart2 := "cart_2"
	// Product 6 (Apex Grinder) has stock 4.
	if _, err := st.AddCartItem(cart1, "prod_seed_00000006", 2); err != nil {
		t.Fatalf("AddCartItem cart1 failed: %v", err)
	}
	if _, err := st.AddCartItem(cart1, "prod_seed_00000008", 1); err != nil {
		t.Fatalf("AddCartItem cart1 item2 failed: %v", err)
	}

	req := sampleCheckoutReq()
	res1, err := st.Checkout(context.Background(), cart1, "key-abc-123", req, sealKey)
	if err != nil {
		t.Fatalf("Checkout failed: %v", err)
	}
	if res1.IdempotentReplay || res1.LookupToken == "" {
		t.Fatalf("expected fresh checkout with lookup token, got %+v", res1)
	}
	if res1.Order.TotalCents != 28900*2+2650 {
		t.Fatalf("unexpected order total: %d", res1.Order.TotalCents)
	}

	// Stock decremented atomically and cart cleared.
	grinder, _ := st.GetProduct("prod_seed_00000006")
	if grinder.StockQty != 2 {
		t.Fatalf("expected grinder stock 2, got %d", grinder.StockQty)
	}
	if len(st.GetCartView(cart1).Items) != 0 {
		t.Fatal("expected cart1 to be cleared after checkout")
	}

	// Replay with identical payload & Idempotency-Key returns same order and unsealed LookupToken without double-deducting.
	resReplay, err := st.Checkout(context.Background(), cart1, "key-abc-123", req, sealKey)
	if err != nil {
		t.Fatalf("Idempotent replay failed: %v", err)
	}
	if !resReplay.IdempotentReplay || resReplay.Order.ID != res1.Order.ID || resReplay.LookupToken != res1.LookupToken {
		t.Fatalf("unexpected replay result: %+v", resReplay)
	}
	grinder, _ = st.GetProduct("prod_seed_00000006")
	if grinder.StockQty != 2 {
		t.Fatalf("idempotent replay must not re-decrement stock, got %d", grinder.StockQty)
	}

	// Reusing same Idempotency-Key on cart1 with DIFFERENT payload fails with ErrIdempotencyConflict.
	diffReq := req
	diffReq.City = "Seattle"
	if _, err := st.Checkout(context.Background(), cart1, "key-abc-123", diffReq, sealKey); !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on altered payload, got %v", err)
	}

	// Another cart using the SAME Idempotency-Key succeeds independently (scoped per cartID).
	if _, err := st.AddCartItem(cart2, "prod_seed_00000008", 1); err != nil {
		t.Fatalf("AddCartItem cart2 failed: %v", err)
	}
	res2, err := st.Checkout(context.Background(), cart2, "key-abc-123", req, sealKey)
	if err != nil {
		t.Fatalf("Checkout on cart2 with same Idempotency-Key should succeed, got %v", err)
	}
	if res2.Order.ID == res1.Order.ID || res2.IdempotentReplay {
		t.Fatal("cart2 checkout must create a separate order")
	}

	// LookupOrder succeeds with valid token and fails with wrong token or unknown order number.
	receipt, err := st.LookupOrder(res1.Order.OrderNumber, res1.LookupToken)
	if err != nil {
		t.Fatalf("LookupOrder failed: %v", err)
	}
	if receipt.MaskedEmail != "m***@roastcraft.example" || receipt.OrderNumber != res1.Order.OrderNumber {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if _, err := st.LookupOrder(res1.Order.OrderNumber, "wrong-token"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong lookup token, got %v", err)
	}
	if _, err := st.LookupOrder("RC-99999999-AAAAAA", res1.LookupToken); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown order number, got %v", err)
	}

	// Reload from disk and verify persistence.
	reloaded, err := Open(dataPath)
	if err != nil {
		t.Fatalf("Reload Open failed: %v", err)
	}
	reloadedReceipt, err := reloaded.LookupOrder(res1.Order.OrderNumber, res1.LookupToken)
	if err != nil || reloadedReceipt.TotalCents != res1.Order.TotalCents {
		t.Fatalf("reloaded lookup mismatch: err=%v receipt=%+v", err, reloadedReceipt)
	}
}

func TestOrderFSMCancelRestockSoftArchiveAndMetrics(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	var sealKey [32]byte
	sealKey = sha256.Sum256([]byte("fsm-seal-key"))

	cartID := "cart_fsm"
	if _, err := st.AddCartItem(cartID, "prod_seed_00000006", 2); err != nil {
		t.Fatalf("AddCartItem failed: %v", err)
	}
	res, err := st.Checkout(context.Background(), cartID, "fsm-order-1", sampleCheckoutReq(), sealKey)
	if err != nil {
		t.Fatalf("Checkout failed: %v", err)
	}
	ordID := res.Order.ID

	// DeleteProduct on referenced product soft-archives instead of hard-deleting.
	archived, err := st.DeleteProduct("prod_seed_00000006")
	if err != nil || !archived {
		t.Fatalf("expected soft-archive for ordered product, got archived=%v err=%v", archived, err)
	}
	if _, err := st.GetPublicProductByID("prod_seed_00000006"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("archived product should be hidden from public queries")
	}

	// Invalid FSM jump pending -> shipped fails.
	if _, err := st.TransitionOrderStatus(ordID, domain.OrderStatusShipped, "skip", "admin"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition, got %v", err)
	}

	// Valid pending -> confirmed -> preparing -> cancelled restores stock and refunds.
	if _, err := st.TransitionOrderStatus(ordID, domain.OrderStatusConfirmed, "confirmed", "admin"); err != nil {
		t.Fatalf("pending->confirmed failed: %v", err)
	}
	if _, err := st.TransitionOrderStatus(ordID, domain.OrderStatusPreparing, "roasting", "admin"); err != nil {
		t.Fatalf("confirmed->preparing failed: %v", err)
	}
	cancelled, err := st.TransitionOrderStatus(ordID, domain.OrderStatusCancelled, "customer requested", "admin")
	if err != nil {
		t.Fatalf("preparing->cancelled failed: %v", err)
	}
	if cancelled.PaymentStatus != domain.PaymentStatusRefunded {
		t.Fatalf("expected payment_status=refunded, got %q", cancelled.PaymentStatus)
	}

	prod, err := st.GetProduct("prod_seed_00000006")
	if err != nil || prod.StockQty != 4 {
		t.Fatalf("expected cancelled order to restore grinder stock to 4, got stock=%d err=%v", prod.StockQty, err)
	}

	// Terminal state cancelled cannot transition again (no double restock).
	if _, err := st.TransitionOrderStatus(ordID, domain.OrderStatusCancelled, "retry", "admin"); !errors.Is(err, domain.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition from terminal cancelled state, got %v", err)
	}

	metrics := st.GetDashboardMetrics()
	if metrics.RevenueCents != 0 || metrics.OrdersByStatus[domain.OrderStatusCancelled] != 1 {
		t.Fatalf("cancelled order should be excluded from revenue: %+v", metrics)
	}
}

func TestCorruptedStoreFailsClosed(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "store.json")
	if _, err := Open(dataPath); err != nil {
		t.Fatalf("initial Open failed: %v", err)
	}

	raw, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var env storeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("Unmarshal envelope failed: %v", err)
	}
	// Tamper with checksum.
	env.Checksum = strings.Repeat("0", 64)
	tampered, _ := json.Marshal(env)
	if err := os.WriteFile(dataPath, tampered, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	if _, err := Open(dataPath); !errors.Is(err, domain.ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on checksum mismatch, got %v", err)
	}

	// Malformed JSON fails closed too.
	if err := os.WriteFile(dataPath, []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if _, err := Open(dataPath); !errors.Is(err, domain.ErrStoreCorrupted) {
		t.Fatalf("expected ErrStoreCorrupted on malformed JSON, got %v", err)
	}
}

func TestDuplicateSKUAndSlugConflict(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	_, err = st.CreateProduct(domain.ProductInput{
		SKU:         "kk-web-001",
		Slug:        "unique-new-slug",
		Name:        "Duplicate SKU Service",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Testing duplicate SKU check.",
		PriceCents:  1500,
		StockQty:    10,
		Active:      true,
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate SKU, got %v", err)
	}

	_, err = st.CreateProduct(domain.ProductInput{
		SKU:         "KK-NEW-999",
		Slug:        "audit-skorosti-sayta",
		Name:        "Duplicate Slug Service",
		Category:    domain.CategoryCoffeeBeans,
		Description: "Testing duplicate slug check.",
		PriceCents:  1500,
		StockQty:    10,
		Active:      true,
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate slug, got %v", err)
	}
}

func TestConcurrentLastItemCheckoutAtomicity(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	one := 1
	if _, err := st.PatchProduct("prod_seed_00000006", domain.ProductPatch{StockQty: &one}); err != nil {
		t.Fatalf("PatchProduct failed: %v", err)
	}

	const workers = 12
	for i := 0; i < workers; i++ {
		cid := hex.EncodeToString([]byte{byte(i + 1)})
		if _, err := st.AddCartItem("cart_"+cid, "prod_seed_00000006", 1); err != nil {
			t.Fatalf("AddCartItem %d failed: %v", i, err)
		}
	}

	sealKey := sha256.Sum256([]byte("concurrent-seal-key"))
	req := sampleCheckoutReq()

	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	stockFailures := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cid := "cart_" + hex.EncodeToString([]byte{byte(idx + 1)})
			_, err := st.Checkout(context.Background(), cid, "", req, sealKey)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else if errors.Is(err, domain.ErrInsufficientStock) {
				stockFailures++
			} else {
				t.Errorf("unexpected error from worker %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if successes != 1 || stockFailures != workers-1 {
		t.Fatalf("expected 1 success and %d stock failures, got successes=%d stockFailures=%d", workers-1, successes, stockFailures)
	}
	prod, _ := st.GetProduct("prod_seed_00000006")
	if prod.StockQty != 0 {
		t.Fatalf("expected final stock 0, got %d", prod.StockQty)
	}
}

func TestStaleCartAndIdempotencyPruning(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return base }

	if _, err := st.AddCartItem("stale_cart", "prod_seed_00000001", 1); err != nil {
		t.Fatalf("AddCartItem stale_cart failed: %v", err)
	}
	if _, err := st.AddCartItem("idem_cart", "prod_seed_00000001", 1); err != nil {
		t.Fatalf("AddCartItem idem_cart failed: %v", err)
	}
	sealKey := sha256.Sum256([]byte("prune-seal"))
	if _, err := st.Checkout(context.Background(), "idem_cart", "expiring-key", sampleCheckoutReq(), sealKey); err != nil {
		t.Fatalf("Checkout failed: %v", err)
	}

	// Advance clock by 8 days (exceeds 24h idempotency TTL and 7d cart TTL) and trigger a mutation.
	st.now = func() time.Time { return base.Add(8 * 24 * time.Hour) }
	if _, err := st.AddCartItem("fresh_cart", "prod_seed_00000002", 1); err != nil {
		t.Fatalf("AddCartItem fresh_cart failed: %v", err)
	}

	st.mu.RLock()
	_, hasStaleCart := st.state.Carts["stale_cart"]
	idemCount := len(st.state.Idempotency)
	st.mu.RUnlock()

	if hasStaleCart {
		t.Fatal("expected 8-day-old cart to be pruned")
	}
	if idemCount != 0 {
		t.Fatalf("expected expired idempotency records to be pruned, got %d", idemCount)
	}
}

func TestBoundedCartEviction(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return base }

	st.mu.Lock()
	for i := 0; i < MaxPersistedCarts; i++ {
		id := "cart_bulk_" + strings.Repeat("0", 4-len(strconvItoa(i))) + strconvItoa(i)
		st.state.Carts[id] = domain.Cart{
			ID:        id,
			Items:     []domain.CartItem{{ProductID: "prod_seed_00000001", Quantity: 1}},
			UpdatedAt: base.Add(-time.Duration(MaxPersistedCarts-i) * time.Second),
		}
	}
	st.mu.Unlock()

	// Adding one more cart must evict the oldest (cart_bulk_0000) while keeping newer carts and the new cart.
	if _, err := st.AddCartItem("cart_newest_active", "prod_seed_00000001", 2); err != nil {
		t.Fatalf("AddCartItem over capacity failed: %v", err)
	}

	st.mu.RLock()
	total := len(st.state.Carts)
	_, hasOldest := st.state.Carts["cart_bulk_0000"]
	_, hasRecent := st.state.Carts["cart_bulk_4999"]
	_, hasNew := st.state.Carts["cart_newest_active"]
	st.mu.RUnlock()

	if total != MaxPersistedCarts {
		t.Fatalf("expected persisted carts capped at %d, got %d", MaxPersistedCarts, total)
	}
	if hasOldest {
		t.Fatal("expected oldest cart_bulk_0000 to be evicted")
	}
	if !hasRecent || !hasNew {
		t.Fatal("expected recent and newly created carts to remain intact")
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [16]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
