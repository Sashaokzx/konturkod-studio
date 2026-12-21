package tests

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"roastcraft/internal/domain"
	"roastcraft/internal/store"
)

func TestReliabilityInputAndProtocolResilience(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	assert4xx := func(name string, status int, wantStatuses ...int) {
		t.Helper()
		if status >= 500 {
			t.Fatalf("%s returned HTTP %d (server error forbidden)", name, status)
		}
		if len(wantStatuses) == 0 {
			if status < 400 || status >= 500 {
				t.Fatalf("%s returned HTTP %d, want 4xx", name, status)
			}
			return
		}
		for _, w := range wantStatuses {
			if status == w {
				return
			}
		}
		t.Fatalf("%s returned HTTP %d, want one of %v", name, status, wantStatuses)
	}

	// 1. Malformed JSON
	st, _, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id": "prod_seed_00000001", "quantity": `)
	assert4xx("malformed JSON", st, http.StatusBadRequest)

	// 2. Unknown JSON fields
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1,"price_cents":1}`)
	assert4xx("unknown field on cart add", st, http.StatusBadRequest)

	// 3. Trailing JSON garbage
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":1}{"b":2}`)
	assert4xx("trailing JSON garbage", st, http.StatusBadRequest)

	// 4. Wrong Content-Type -> 415
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, map[string]string{
		"Content-Type": "text/plain",
	}, `{"product_id":"prod_seed_00000001","quantity":1}`)
	assert4xx("wrong content-type text/plain", st, http.StatusUnsupportedMediaType)

	// 5. application/json; charset=utf-8 accepted cleanly
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, map[string]string{
		"Content-Type": "application/json; charset=utf-8",
	}, `{"product_id":"prod_seed_00000001","quantity":1}`)
	if st != http.StatusOK {
		t.Fatalf("application/json; charset=utf-8 returned %d, want 200", st)
	}

	// 6. Oversized bodies -> 413
	oversizedSmall := `{"product_id":"prod_seed_00000001","quantity":1,"pad":"` + strings.Repeat("a", 70*1024) + `"}`
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, oversizedSmall)
	assert4xx("oversized >64KiB cart body", st, http.StatusRequestEntityTooLarge)

	oversizedLarge := `{"full_name":"` + strings.Repeat("a", (1<<20)+1024) + `"}`
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, oversizedLarge)
	assert4xx("oversized >1MiB checkout body", st, http.StatusRequestEntityTooLarge)

	// 7. Negative / zero / over-99 quantities
	for _, badQty := range []int{-5, 0, 100, 999999} {
		st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
			"product_id": "prod_seed_00000001",
			"quantity":   badQty,
		})
		assert4xx(fmt.Sprintf("bad cart qty %d", badQty), st, http.StatusBadRequest)
	}

	// 8. int64 overflow quantities/prices
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":9223372036854775807}`)
	assert4xx("max int64 cart quantity", st, http.StatusBadRequest)

	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, `{"product_id":"prod_seed_00000001","quantity":99999999999999999999}`)
	assert4xx("uint overflow cart quantity", st, http.StatusBadRequest)

	st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, `{"sku":"RC-OVF-1","slug":"overflow-item","name":"Overflow Test","category":"coffee-beans","description":"Test","price_cents":9223372036854775807,"stock_qty":1,"active":true}`)
	assert4xx("max int64 product price", st, http.StatusBadRequest)

	st, _, _ = doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, `{"sku":"RC-OVF-2","slug":"overflow-item-2","name":"Overflow Test 2","category":"coffee-beans","description":"Test","price_cents":99999999999999999999,"stock_qty":1,"active":true}`)
	assert4xx("json int64 overflow product price", st, http.StatusBadRequest)

	// 9. Invalid Idempotency-Key
	for _, badKey := range []string{"bad key spaces", "key/with/slash", strings.Repeat("k", 129)} {
		st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, map[string]string{
			"Idempotency-Key": badKey,
		}, validCheckoutPayload(""))
		assert4xx("invalid Idempotency-Key", st, http.StatusBadRequest)
	}

	// 10. Invalid CheckoutRequest fields (including unknown role/price/raw card fields)
	badCheckouts := []struct {
		name string
		body any
	}{
		{"unknown price_cents", `{"full_name":"Maya Lin","email":"maya@example.com","phone":"555-123-4567","address_line":"123 Main St","city":"Portland","postal_code":"97205","cardholder_name":"Maya Lin","payment_method":"card_sim","card_last4":"4242","price_cents":1}`},
		{"bad email", domain.CheckoutRequest{FullName: "Maya Lin", Email: "not-an-email", Phone: "555-123-4567", AddressLine: "123 Main St", City: "Portland", PostalCode: "97205", CardholderName: "Maya Lin", PaymentMethod: "card_sim", CardLast4: "4242"}},
		{"missing card_last4 for card_sim", domain.CheckoutRequest{FullName: "Maya Lin", Email: "maya@example.com", Phone: "555-123-4567", AddressLine: "123 Main St", City: "Portland", PostalCode: "97205", CardholderName: "Maya Lin", PaymentMethod: "card_sim", CardLast4: ""}},
		{"card_last4 present for wallet_sim", domain.CheckoutRequest{FullName: "Maya Lin", Email: "maya@example.com", Phone: "555-123-4567", AddressLine: "123 Main St", City: "Portland", PostalCode: "97205", CardholderName: "Maya Lin", PaymentMethod: "wallet_sim", CardLast4: "4242"}},
		{"bad phone", domain.CheckoutRequest{FullName: "Maya Lin", Email: "maya@example.com", Phone: "abc", AddressLine: "123 Main St", City: "Portland", PostalCode: "97205", CardholderName: "Maya Lin", PaymentMethod: "wallet_sim"}},
	}
	for _, bc := range badCheckouts {
		st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, bc.body)
		assert4xx("checkout "+bc.name, st, http.StatusBadRequest)
	}

	// Complete valid checkout so we have an order to test invalid FSM transitions
	st, chkRaw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("valid checkout failed: %d %s", st, string(chkRaw))
	}
	var chkOut struct {
		OrderNumber string `json:"order_number"`
	}
	decodeJSONBody(t, chkRaw, &chkOut)

	st, listRaw, _ := getBodyString(t, admin, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("admin list orders status=%d", st)
	}
	var ordersList struct {
		Orders []domain.AdminOrderView `json:"orders"`
	}
	decodeJSONBody(t, []byte(listRaw), &ordersList)
	if len(ordersList.Orders) != 1 {
		t.Fatalf("expected exactly 1 order, got %d", len(ordersList.Orders))
	}
	ordID := ordersList.Orders[0].ID

	// 11. Invalid FSM transitions: pending -> delivered, unknown status
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{
		"status": "delivered",
	})
	assert4xx("FSM pending->delivered", st, http.StatusConflict)

	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{
		"status": "bogus_status",
	})
	assert4xx("FSM unknown status", st, http.StatusBadRequest)

	// Transition to cancelled, then attempt double cancel -> 409, and verify stock is exactly original (28)
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{
		"status": "cancelled",
	})
	if st != http.StatusOK {
		t.Fatalf("cancel order status=%d", st)
	}
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{
		"status": "cancelled",
	})
	assert4xx("FSM double cancelled", st, http.StatusConflict)

	// Create a second order and advance to delivered, then verify delivered -> cancelled fails with 409
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   1,
	})
	if st != http.StatusOK {
		t.Fatalf("re-add item status=%d", st)
	}
	st, chk2Raw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout 2 status=%d", st)
	}
	var chk2Out struct {
		OrderNumber string `json:"order_number"`
	}
	decodeJSONBody(t, chk2Raw, &chk2Out)
	st, list2Raw, _ := getBodyString(t, admin, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("list orders 2 status=%d", st)
	}
	decodeJSONBody(t, []byte(list2Raw), &ordersList)
	var ord2ID string
	for _, o := range ordersList.Orders {
		if o.OrderNumber == chk2Out.OrderNumber {
			ord2ID = o.ID
		}
	}
	for _, next := range []string{"confirmed", "preparing", "shipped", "delivered"} {
		st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ord2ID+"/status", adminCSRF, nil, map[string]string{"status": next})
		if st != http.StatusOK {
			t.Fatalf("advance to %s status=%d", next, st)
		}
	}
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ord2ID+"/status", adminCSRF, nil, map[string]string{"status": "cancelled"})
	assert4xx("FSM delivered->cancelled", st, http.StatusConflict)

	// Verify store integrity: stock is 28 - 1 = 27 (first cancelled restored, second delivered kept)
	p, err := app.store.GetPublicProductByID("prod_seed_00000001")
	if err != nil || p.StockQty != 27 {
		t.Fatalf("store integrity check failed: stock=%d err=%v", p.StockQty, err)
	}
}

func TestReliabilityDeletedAndDeactivatedCartProduct(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Create two new products: one to hard-delete, one to deactivate
	st, rawA, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-CART-DEL", Slug: "cart-hard-delete-test", Name: "Cart Hard Delete Bean",
		Category: domain.CategoryCoffeeBeans, Description: "Will be deleted.", PriceCents: 1500, StockQty: 10, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product A status=%d", st)
	}
	var pA struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, rawA, &pA)

	st, rawB, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-CART-INACT", Slug: "cart-deactivate-test", Name: "Cart Deactivate Bean",
		Category: domain.CategoryCoffeeBeans, Description: "Will be deactivated.", PriceCents: 1600, StockQty: 10, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product B status=%d", st)
	}
	var pB struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, rawB, &pB)

	// Customer adds both to cart
	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	for _, pid := range []string{pA.Product.ID, pB.Product.ID} {
		st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
			"product_id": pid,
			"quantity":   1,
		})
		if st != http.StatusOK {
			t.Fatalf("add %s to cart status=%d", pid, st)
		}
	}

	// Admin hard-deletes product A and deactivates product B
	st, _, _ = doJSONReq(t, admin, http.MethodDelete, base+"/api/admin/products/"+pA.Product.ID, adminCSRF, nil, nil)
	if st != http.StatusOK {
		t.Fatalf("delete product A status=%d", st)
	}
	activeFalse := false
	st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/products/"+pB.Product.ID, adminCSRF, nil, domain.ProductPatch{
		Active: &activeFalse,
	})
	if st != http.StatusOK {
		t.Fatalf("deactivate product B status=%d", st)
	}

	// GET /api/cart returns 200 cleanly with checkout_ready: false and both items marked unavailable
	st, cartRaw, _ := getBodyString(t, cust, base+"/api/cart")
	if st != http.StatusOK {
		t.Fatalf("GET /api/cart with unavailable products status=%d, want 200", st)
	}
	var cartOut struct {
		Cart domain.CartView `json:"cart"`
	}
	decodeJSONBody(t, []byte(cartRaw), &cartOut)
	if cartOut.Cart.CheckoutReady {
		t.Fatalf("expected checkout_ready=false, got true")
	}
	if len(cartOut.Cart.Items) != 2 {
		t.Fatalf("expected 2 cart line views, got %d", len(cartOut.Cart.Items))
	}
	for _, line := range cartOut.Cart.Items {
		if line.Available || line.UnavailableReason != domain.UnavailableReasonProduct {
			t.Fatalf("expected unavailable product line, got %+v", line)
		}
	}

	// POST /api/checkout fails cleanly with 409 Conflict
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusConflict {
		t.Fatalf("checkout with unavailable products status=%d, want 409", st)
	}
}

func TestReliabilityConcurrencyLastUnitCheckout(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Create limited product with stock = 1
	st, raw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-RACE-001", Slug: "single-unit-geisha-lot", Name: "Single Unit Geisha Lot",
		Category: domain.CategoryCoffeeBeans, Description: "Micro-lot with 1 unit.", PriceCents: 5500, StockQty: 1, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create limited product status=%d", st)
	}
	var pOut struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, raw, &pOut)
	prodID := pOut.Product.ID

	const workers = 20
	type racer struct {
		client *http.Client
		csrf   string
	}
	racers := make([]racer, workers)
	for i := 0; i < workers; i++ {
		c := newTestClient(t)
		csrf := fetchCSRF(t, c, base)
		addSt, _, _ := doJSONReq(t, c, http.MethodPost, base+"/api/cart/items", csrf, nil, map[string]any{
			"product_id": prodID,
			"quantity":   1,
		})
		if addSt != http.StatusOK {
			t.Fatalf("racer %d add to cart status=%d", i, addSt)
		}
		racers[i] = racer{client: c, csrf: csrf}
	}

	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var createdCount, conflictCount, otherCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			chkSt, _, _ := doJSONReq(t, racers[idx].client, http.MethodPost, base+"/api/checkout", racers[idx].csrf, nil, validCheckoutPayload(fmt.Sprintf("racer-%d", idx)))
			switch chkSt {
			case http.StatusCreated:
				createdCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}(i)
	}

	close(startGate)
	wg.Wait()

	if createdCount.Load() != 1 || conflictCount.Load() != workers-1 || otherCount.Load() != 0 {
		t.Fatalf("last-unit race unexpected counts: 201=%d 409=%d other=%d", createdCount.Load(), conflictCount.Load(), otherCount.Load())
	}

	prodAfter, err := app.store.GetPublicProductByID(prodID)
	if err != nil || prodAfter.StockQty != 0 {
		t.Fatalf("expected final stock=0, got %d (err=%v)", prodAfter.StockQty, err)
	}
}

func TestReliabilityConcurrencyIdempotentCheckoutReplay(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	c := newTestClient(t)
	csrf := fetchCSRF(t, c, base)

	// Initial stock of prod_seed_00000001 is 28; order 3 units -> expect 25 after all 15 replays
	st, _, _ := doJSONReq(t, c, http.MethodPost, base+"/api/cart/items", csrf, nil, map[string]any{
		"product_id": "prod_seed_00000001",
		"quantity":   3,
	})
	if st != http.StatusOK {
		t.Fatalf("add to cart status=%d", st)
	}

	const workers = 15
	const idemKey = "concurrent-replay-key-001"
	payload := validCheckoutPayload("Concurrent replay")

	startGate := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]string, workers)
	statuses := make([]int, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			chkSt, raw, _ := doJSONReq(t, c, http.MethodPost, base+"/api/checkout", csrf, map[string]string{
				"Idempotency-Key": idemKey,
			}, payload)
			statuses[idx] = chkSt
			var out struct {
				OrderNumber string `json:"order_number"`
			}
			if json.Unmarshal(raw, &out) == nil {
				results[idx] = out.OrderNumber
			}
		}(i)
	}

	close(startGate)
	wg.Wait()

	createdCnt := 0
	replayCnt := 0
	firstOrder := results[0]
	if firstOrder == "" {
		t.Fatalf("empty order_number in worker 0 (status=%d)", statuses[0])
	}
	for i := 0; i < workers; i++ {
		if statuses[i] == http.StatusCreated {
			createdCnt++
		} else if statuses[i] == http.StatusOK {
			replayCnt++
		} else {
			t.Fatalf("worker %d returned unexpected status %d", i, statuses[i])
		}
		if results[i] != firstOrder {
			t.Fatalf("worker %d got order %q, want %q", i, results[i], firstOrder)
		}
	}
	if createdCnt != 1 || replayCnt != workers-1 {
		t.Fatalf("expected 1x 201 and %dx 200, got 201=%d 200=%d", workers-1, createdCnt, replayCnt)
	}

	prodAfter, err := app.store.GetPublicProductByID("prod_seed_00000001")
	if err != nil || prodAfter.StockQty != 25 {
		t.Fatalf("expected stock=25 (decremented once), got %d (err=%v)", prodAfter.StockQty, err)
	}
}

func TestReliabilityConcurrencyOrderCancelVsShipped(t *testing.T) {
	app := newTestApp(t)
	base := app.server.URL

	admin := newTestClient(t)
	adminCSRF := loginAdminClient(t, admin, base)

	// Create dedicated product with stock 10
	st, pRaw, _ := doJSONReq(t, admin, http.MethodPost, base+"/api/admin/products", adminCSRF, nil, domain.ProductInput{
		SKU: "RC-FSM-RACE", Slug: "fsm-race-kettle", Name: "FSM Race Kettle",
		Category: domain.CategoryBrewingGear, Description: "FSM concurrency target.", PriceCents: 6000, StockQty: 10, Active: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("create product status=%d", st)
	}
	var pOut struct {
		Product domain.Product `json:"product"`
	}
	decodeJSONBody(t, pRaw, &pOut)
	prodID := pOut.Product.ID

	cust := newTestClient(t)
	custCSRF := fetchCSRF(t, cust, base)
	st, _, _ = doJSONReq(t, cust, http.MethodPost, base+"/api/cart/items", custCSRF, nil, map[string]any{
		"product_id": prodID,
		"quantity":   4,
	})
	if st != http.StatusOK {
		t.Fatalf("add cart status=%d", st)
	}
	st, chkRaw, _ := doJSONReq(t, cust, http.MethodPost, base+"/api/checkout", custCSRF, nil, validCheckoutPayload(""))
	if st != http.StatusCreated {
		t.Fatalf("checkout status=%d", st)
	}
	var chkOut struct {
		OrderNumber string `json:"order_number"`
	}
	decodeJSONBody(t, chkRaw, &chkOut)

	st, listRaw, _ := getBodyString(t, admin, base+"/api/admin/orders")
	if st != http.StatusOK {
		t.Fatalf("list orders status=%d", st)
	}
	var ordersList struct {
		Orders []domain.AdminOrderView `json:"orders"`
	}
	decodeJSONBody(t, []byte(listRaw), &ordersList)
	ordID := ordersList.Orders[0].ID

	// Advance to preparing (from which both cancelled and shipped are valid!)
	for _, next := range []string{"confirmed", "preparing"} {
		st, _, _ = doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{"status": next})
		if st != http.StatusOK {
			t.Fatalf("advance to %s status=%d", next, st)
		}
	}

	const workers = 10
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var okCount, conflictCount, otherCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		target := "cancelled"
		if i%2 == 1 {
			target = "shipped"
		}
		go func(nextStatus string) {
			defer wg.Done()
			<-startGate
			trSt, _, _ := doJSONReq(t, admin, http.MethodPatch, base+"/api/admin/orders/"+ordID+"/status", adminCSRF, nil, map[string]string{
				"status": nextStatus,
				"note":   "Concurrent race",
			})
			switch trSt {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}(target)
	}

	close(startGate)
	wg.Wait()

	if okCount.Load() != 1 || conflictCount.Load() != workers-1 || otherCount.Load() != 0 {
		t.Fatalf("expected 1 winning transition and %d conflicts, got ok=%d 409=%d other=%d", workers-1, okCount.Load(), conflictCount.Load(), otherCount.Load())
	}

	ordAfter, err := app.store.GetOrder(ordID)
	if err != nil {
		t.Fatalf("GetOrder: %v", err)
	}
	prodAfter, err := app.store.GetProduct(prodID)
	if err != nil {
		t.Fatalf("GetProduct: %v", err)
	}

	switch ordAfter.Status {
	case domain.OrderStatusCancelled:
		if prodAfter.StockQty != 10 {
			t.Fatalf("cancelled order should restore stock once to 10, got %d", prodAfter.StockQty)
		}
		if ordAfter.PaymentStatus != domain.PaymentStatusRefunded {
			t.Fatalf("expected refunded payment_status, got %s", ordAfter.PaymentStatus)
		}
	case domain.OrderStatusShipped:
		if prodAfter.StockQty != 6 {
			t.Fatalf("shipped order should keep stock at 6, got %d", prodAfter.StockQty)
		}
	default:
		t.Fatalf("unexpected final order status %q", ordAfter.Status)
	}
}

func TestReliabilityDurabilityFailClosedOnCorruptedStore(t *testing.T) {
	dir := t.TempDir()
	dataFile := filepath.Join(dir, "store.json")

	st, err := store.Open(dataFile)
	if err != nil {
		t.Fatalf("initial store.Open: %v", err)
	}
	if len(st.ListAllProducts()) != 12 {
		t.Fatalf("expected 12 seeded products")
	}

	raw, err := os.ReadFile(dataFile)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("Unmarshal envelope: %v", err)
	}
	env["checksum"] = strings.Repeat("0", 64)
	corrupted, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal corrupted envelope: %v", err)
	}
	if err := os.WriteFile(dataFile, corrupted, 0o600); err != nil {
		t.Fatalf("WriteFile corrupted: %v", err)
	}

	_, err = store.Open(dataFile)
	if !errors.Is(err, domain.ErrStoreCorrupted) {
		t.Fatalf("store.Open on corrupted checksum returned %v, want ErrStoreCorrupted", err)
	}
}

func TestReliabilityLiveBinarySmokeCheck(t *testing.T) {
	tmpDir := t.TempDir()
	binName := "roastcraft-server"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	// Build ./cmd/server from module root (parent of tests/)
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}
	goExe := "go"
	if found, lookErr := exec.LookPath("go"); lookErr == nil {
		goExe = found
	} else {
		candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
		if runtime.GOOS == "windows" {
			candidate += ".exe"
		}
		goExe = candidate
	}
	buildCmd := exec.Command(goExe, "build", "-o", binPath, "./cmd/server")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/server failed: %v\n%s", err, string(out))
	}

	// Reserve an ephemeral localhost port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ephemeral: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dataFile := filepath.Join(tmpDir, "live_store.json")
	cmd := exec.Command(binPath)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(),
		"ROASTCRAFT_ENV=development",
		"ROASTCRAFT_ADDR="+addr,
		"ROASTCRAFT_DATA_FILE="+dataFile,
		"ROASTCRAFT_ADMIN_USER="+testAdminUser,
		"ROASTCRAFT_ADMIN_PASSWORD="+testAdminPassword,
		"ROASTCRAFT_PBKDF2_ITERS=10000",
	)
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start server binary: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	baseURL := "http://" + addr
	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Poll /healthz until ready
	ready := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(baseURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("live server binary failed to become ready on %s; stderr:\n%s", addr, stderrBuf.String())
	}

	// Burst of concurrent requests across /healthz and /api/products
	const burst = 30
	var wg sync.WaitGroup
	var errCount, serverErrCount atomic.Int32
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			target := baseURL + "/healthz"
			if idx%2 == 1 {
				target = baseURL + "/api/products"
			}
			resp, err := httpClient.Get(target)
			if err != nil {
				errCount.Add(1)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				serverErrCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if errCount.Load() != 0 || serverErrCount.Load() != 0 {
		t.Fatalf("live smoke burst failed: netErr=%d badStatus=%d", errCount.Load(), serverErrCount.Load())
	}

	// Cleanly shut down server process
	if runtime.GOOS == "windows" {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("stop live binary: %v", err)
		}
		_, _ = cmd.Process.Wait()
	} else {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatalf("signal interrupt live binary: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("live binary clean exit error: %v", err)
		}
	}
}
