package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"roastcraft/internal/domain"
)

const (
	envelopeVersion   = 1
	cartTTL           = 7 * 24 * time.Hour
	idempotencyTTL    = 24 * time.Hour
	maxRenameAttempt  = 5
	MaxPersistedCarts = 5000
)

var renameBackoffs = []time.Duration{
	15 * time.Millisecond,
	18 * time.Millisecond,
	20 * time.Millisecond,
	22 * time.Millisecond,
	25 * time.Millisecond,
}

// IdempotencyRecord tracks a 24h-scoped checkout replay entry with an AES-GCM sealed lookup token.
type IdempotencyRecord struct {
	ScopeKey          string    `json:"scope_key"`
	PayloadHash       string    `json:"payload_hash"`
	RequestHash       string    `json:"request_hash"`
	OrderID           string    `json:"order_id"`
	SealedLookupToken string    `json:"sealed_lookup_token"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// StoreState is the persisted inner state of FileStore.
type StoreState struct {
	Products    map[string]domain.Product    `json:"products"`
	Carts       map[string]domain.Cart       `json:"carts"`
	Orders      map[string]domain.Order      `json:"orders"`
	Idempotency map[string]IdempotencyRecord `json:"idempotency"`
}

type storeEnvelope struct {
	Version  int             `json:"version"`
	Checksum string          `json:"checksum"`
	State    json.RawMessage `json:"state"`
}

// FileStore provides thread-safe, durable, checksum-verified JSON persistence.
type FileStore struct {
	mu       sync.RWMutex
	dataFile string
	state    StoreState
	now      func() time.Time
}

// Open loads an existing store file (verifying its SHA-256 checksum envelope) or initializes a seeded store.
func Open(dataFile string) (*FileStore, error) {
	if strings.TrimSpace(dataFile) == "" {
		return nil, errors.New("store data file path cannot be empty")
	}
	cleanPath := filepath.Clean(dataFile)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o750); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}

	fs := &FileStore{
		dataFile: cleanPath,
		now:      func() time.Time { return time.Now().UTC() },
	}

	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			now := fs.now()
			initial := StoreState{
				Products:    SeedProducts(now),
				Carts:       make(map[string]domain.Cart),
				Orders:      make(map[string]domain.Order),
				Idempotency: make(map[string]IdempotencyRecord),
			}
			if err := fs.writeState(initial); err != nil {
				return nil, fmt.Errorf("initialize seed store: %w", err)
			}
			fs.state = initial
			return fs, nil
		}
		return nil, fmt.Errorf("read store file: %w", err)
	}

	var env storeEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, domain.NewError(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", fmt.Sprintf("malformed store envelope: %v", err))
	}
	if env.Version != envelopeVersion {
		return nil, domain.Errorf(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", "unsupported store envelope version %d", env.Version)
	}
	trimmedState := bytes.TrimSpace(env.State)
	if len(trimmedState) == 0 {
		return nil, domain.NewError(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", "empty store state")
	}
	if len(env.Checksum) != 64 {
		return nil, domain.NewError(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", "invalid store checksum length")
	}

	sum := sha256.Sum256(trimmedState)
	expectedChecksum := hex.EncodeToString(sum[:])
	providedChecksum := strings.ToLower(env.Checksum)
	if subtle.ConstantTimeCompare([]byte(expectedChecksum), []byte(providedChecksum)) != 1 {
		return nil, domain.NewError(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", "store checksum verification failed")
	}

	var loaded StoreState
	if err := json.Unmarshal(trimmedState, &loaded); err != nil {
		return nil, domain.NewError(domain.ErrStoreCorrupted, "ERR_STORE_CORRUPTED", fmt.Sprintf("malformed store state: %v", err))
	}
	ensureNonNilMaps(&loaded)
	fs.state = loaded
	return fs, nil
}

// ListPublicProducts returns active, non-archived products matching filter and sort criteria.
func (s *FileStore) ListPublicProducts(filter domain.ProductFilter) []domain.Product {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Query))
	cat := strings.TrimSpace(filter.Category)

	out := make([]domain.Product, 0, len(s.state.Products))
	for _, p := range s.state.Products {
		if !p.IsPubliclyAvailable() {
			continue
		}
		if cat != "" && p.Category != cat {
			continue
		}
		if q != "" && !matchesProductQuery(p, q) {
			continue
		}
		out = append(out, cloneProduct(p))
	}

	sortProducts(out, filter.Sort)
	return out
}

// GetPublicProductBySlug returns an active, non-archived product by slug.
func (s *FileStore) GetPublicProductBySlug(slug string) (domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	target := strings.ToLower(strings.TrimSpace(slug))
	for _, p := range s.state.Products {
		if p.Slug == target && p.IsPubliclyAvailable() {
			return cloneProduct(p), nil
		}
	}
	return domain.Product{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
}

// GetPublicProductByID returns an active, non-archived product by ID.
func (s *FileStore) GetPublicProductByID(id string) (domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	p, ok := s.state.Products[id]
	if !ok || !p.IsPubliclyAvailable() {
		return domain.Product{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}
	return cloneProduct(p), nil
}

// ListAllProducts returns all products (including inactive and archived) for admin management.
func (s *FileStore) ListAllProducts() []domain.Product {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.Product, 0, len(s.state.Products))
	for _, p := range s.state.Products {
		out = append(out, cloneProduct(p))
	}
	sortProducts(out, "featured")
	return out
}

// GetProduct returns any product by ID for admin inspection.
func (s *FileStore) GetProduct(id string) (domain.Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	p, ok := s.state.Products[id]
	if !ok {
		return domain.Product{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}
	return cloneProduct(p), nil
}

// CreateProduct validates and adds a new product to the catalog.
func (s *FileStore) CreateProduct(in domain.ProductInput) (domain.Product, error) {
	clean, err := domain.ValidateProductInput(in)
	if err != nil {
		return domain.Product{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.state.Products {
		if existing.SKU == clean.SKU {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product SKU %q already exists", clean.SKU)
		}
		if existing.Slug == clean.Slug {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product slug %q already exists", clean.Slug)
		}
	}

	idHex, err := randomHex(8)
	if err != nil {
		return domain.Product{}, fmt.Errorf("generate product id: %w", err)
	}
	now := s.now()
	prod := domain.Product{
		ID:          "prod_" + idHex,
		SKU:         clean.SKU,
		Slug:        clean.Slug,
		Name:        clean.Name,
		Category:    clean.Category,
		Description: clean.Description,
		Specs:       maps.Clone(clean.Specs),
		PriceCents:  clean.PriceCents,
		StockQty:    clean.StockQty,
		Active:      clean.Active,
		Archived:    false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	staged := cloneState(s.state)
	staged.Products[prod.ID] = prod
	if err := s.commitLocked(staged, now); err != nil {
		return domain.Product{}, err
	}
	return cloneProduct(prod), nil
}

// UpdateProduct replaces a product's mutable fields.
func (s *FileStore) UpdateProduct(id string, in domain.ProductInput) (domain.Product, error) {
	clean, err := domain.ValidateProductInput(in)
	if err != nil {
		return domain.Product{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.state.Products[id]
	if !ok {
		return domain.Product{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}
	for otherID, other := range s.state.Products {
		if otherID == id {
			continue
		}
		if other.SKU == clean.SKU {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product SKU %q already exists", clean.SKU)
		}
		if other.Slug == clean.Slug {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product slug %q already exists", clean.Slug)
		}
	}

	now := s.now()
	updated := existing
	updated.SKU = clean.SKU
	updated.Slug = clean.Slug
	updated.Name = clean.Name
	updated.Category = clean.Category
	updated.Description = clean.Description
	updated.Specs = maps.Clone(clean.Specs)
	updated.PriceCents = clean.PriceCents
	updated.StockQty = clean.StockQty
	updated.Active = clean.Active
	updated.UpdatedAt = now

	staged := cloneState(s.state)
	staged.Products[id] = updated
	if err := s.commitLocked(staged, now); err != nil {
		return domain.Product{}, err
	}
	return cloneProduct(updated), nil
}

// PatchProduct partially updates a product's fields.
func (s *FileStore) PatchProduct(id string, patch domain.ProductPatch) (domain.Product, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.state.Products[id]
	if !ok {
		return domain.Product{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}
	clean, err := domain.ApplyProductPatch(existing, patch)
	if err != nil {
		return domain.Product{}, err
	}
	for otherID, other := range s.state.Products {
		if otherID == id {
			continue
		}
		if other.SKU == clean.SKU {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product SKU %q already exists", clean.SKU)
		}
		if other.Slug == clean.Slug {
			return domain.Product{}, domain.Errorf(domain.ErrConflict, "ERR_CONFLICT", "product slug %q already exists", clean.Slug)
		}
	}

	now := s.now()
	updated := existing
	updated.SKU = clean.SKU
	updated.Slug = clean.Slug
	updated.Name = clean.Name
	updated.Category = clean.Category
	updated.Description = clean.Description
	updated.Specs = maps.Clone(clean.Specs)
	updated.PriceCents = clean.PriceCents
	updated.StockQty = clean.StockQty
	updated.Active = clean.Active
	updated.UpdatedAt = now

	staged := cloneState(s.state)
	staged.Products[id] = updated
	if err := s.commitLocked(staged, now); err != nil {
		return domain.Product{}, err
	}
	return cloneProduct(updated), nil
}

// DeleteProduct soft-archives products referenced by existing orders and hard-deletes unreferenced products.
// Returns archived=true when soft-archived, archived=false when hard-deleted.
func (s *FileStore) DeleteProduct(id string) (archived bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.state.Products[id]
	if !ok {
		return false, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}

	referenced := false
	for _, ord := range s.state.Orders {
		for _, item := range ord.Items {
			if item.ProductID == id {
				referenced = true
				break
			}
		}
		if referenced {
			break
		}
	}

	now := s.now()
	staged := cloneState(s.state)
	if referenced {
		existing.Archived = true
		existing.Active = false
		existing.UpdatedAt = now
		staged.Products[id] = existing
		if err := s.commitLocked(staged, now); err != nil {
			return false, err
		}
		return true, nil
	}

	delete(staged.Products, id)
	if err := s.commitLocked(staged, now); err != nil {
		return false, err
	}
	return false, nil
}

// GetCartView hydrates a cart against live product records and recomputes authoritative totals.
func (s *FileStore) GetCartView(cartID string) domain.CartView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now()
	return s.buildCartViewLocked(s.state, cartID, now)
}

// AddCartItem accumulates quantity for productID in cartID up to min(99, StockQty) and max 50 distinct SKUs.
func (s *FileStore) AddCartItem(cartID, productID string, qty int) (domain.CartView, error) {
	if strings.TrimSpace(cartID) == "" {
		return domain.CartView{}, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "cart session is required")
	}
	if err := domain.ValidateCartQuantity(qty); err != nil {
		return domain.CartView{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prod, ok := s.state.Products[productID]
	if !ok || !prod.IsPubliclyAvailable() {
		return domain.CartView{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}

	now := s.now()
	staged := cloneState(s.state)
	pruneState(&staged, now)

	cart, exists := staged.Carts[cartID]
	if !exists && len(staged.Carts) >= MaxPersistedCarts {
		evictOldestCarts(&staged, len(staged.Carts)-MaxPersistedCarts+1, cartID)
	}
	cart.ID = cartID

	idx := -1
	for i, it := range cart.Items {
		if it.ProductID == productID {
			idx = i
			break
		}
	}

	if idx >= 0 {
		newQty := cart.Items[idx].Quantity + qty
		if newQty > domain.MaxQuantity {
			return domain.CartView{}, domain.Errorf(domain.ErrCartLimitExceeded, "ERR_CART_LIMIT_EXCEEDED", "maximum %d units per item", domain.MaxQuantity)
		}
		if newQty > prod.StockQty {
			return domain.CartView{}, domain.Errorf(domain.ErrInsufficientStock, "ERR_INSUFFICIENT_STOCK", "only %d unit(s) available for %s", prod.StockQty, prod.Name)
		}
		cart.Items[idx].Quantity = newQty
	} else {
		if len(cart.Items) >= domain.MaxCartDistinctSKUs {
			return domain.CartView{}, domain.Errorf(domain.ErrCartLimitExceeded, "ERR_CART_LIMIT_EXCEEDED", "cart cannot exceed %d distinct items", domain.MaxCartDistinctSKUs)
		}
		if qty > prod.StockQty {
			return domain.CartView{}, domain.Errorf(domain.ErrInsufficientStock, "ERR_INSUFFICIENT_STOCK", "only %d unit(s) available for %s", prod.StockQty, prod.Name)
		}
		cart.Items = append(cart.Items, domain.CartItem{
			ProductID: productID,
			Quantity:  qty,
		})
	}

	cart.UpdatedAt = now
	staged.Carts[cartID] = cart
	if err := s.commitLocked(staged, now); err != nil {
		return domain.CartView{}, err
	}
	return s.buildCartViewLocked(s.state, cartID, now), nil
}

// SetCartItemQuantity sets an exact quantity (0 removes the item).
func (s *FileStore) SetCartItemQuantity(cartID, productID string, qty int) (domain.CartView, error) {
	if strings.TrimSpace(cartID) == "" {
		return domain.CartView{}, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "cart session is required")
	}
	if qty < 0 || qty > domain.MaxQuantity {
		return domain.CartView{}, domain.Errorf(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "quantity must be between 0 and %d", domain.MaxQuantity)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	staged := cloneState(s.state)
	pruneState(&staged, now)

	cart, hasCart := staged.Carts[cartID]
	if qty == 0 {
		if !hasCart {
			return s.buildCartViewLocked(s.state, cartID, now), nil
		}
		filtered := cart.Items[:0]
		for _, it := range cart.Items {
			if it.ProductID != productID {
				filtered = append(filtered, it)
			}
		}
		cart.Items = filtered
		if len(cart.Items) == 0 {
			delete(staged.Carts, cartID)
		} else {
			cart.UpdatedAt = now
			staged.Carts[cartID] = cart
		}
		if err := s.commitLocked(staged, now); err != nil {
			return domain.CartView{}, err
		}
		return s.buildCartViewLocked(s.state, cartID, now), nil
	}

	prod, ok := staged.Products[productID]
	if !ok || !prod.IsPubliclyAvailable() {
		return domain.CartView{}, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found")
	}
	if qty > prod.StockQty {
		return domain.CartView{}, domain.Errorf(domain.ErrInsufficientStock, "ERR_INSUFFICIENT_STOCK", "only %d unit(s) available for %s", prod.StockQty, prod.Name)
	}

	if !hasCart && len(staged.Carts) >= MaxPersistedCarts {
		evictOldestCarts(&staged, len(staged.Carts)-MaxPersistedCarts+1, cartID)
	}

	cart.ID = cartID
	found := false
	for i, it := range cart.Items {
		if it.ProductID == productID {
			cart.Items[i].Quantity = qty
			found = true
			break
		}
	}
	if !found {
		if len(cart.Items) >= domain.MaxCartDistinctSKUs {
			return domain.CartView{}, domain.Errorf(domain.ErrCartLimitExceeded, "ERR_CART_LIMIT_EXCEEDED", "cart cannot exceed %d distinct items", domain.MaxCartDistinctSKUs)
		}
		cart.Items = append(cart.Items, domain.CartItem{
			ProductID: productID,
			Quantity:  qty,
		})
	}
	cart.UpdatedAt = now
	staged.Carts[cartID] = cart
	if err := s.commitLocked(staged, now); err != nil {
		return domain.CartView{}, err
	}
	return s.buildCartViewLocked(s.state, cartID, now), nil
}

// RemoveCartItem removes productID from cartID.
func (s *FileStore) RemoveCartItem(cartID, productID string) (domain.CartView, error) {
	return s.SetCartItemQuantity(cartID, productID, 0)
}

// ClearCart deletes cartID from persisted carts.
func (s *FileStore) ClearCart(cartID string) error {
	if strings.TrimSpace(cartID) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.state.Carts[cartID]; !ok {
		return nil
	}
	now := s.now()
	staged := cloneState(s.state)
	delete(staged.Carts, cartID)
	return s.commitLocked(staged, now)
}

// Checkout atomically validates cart items, deducts stock, creates an Order, clears the cart,
// and persists a 24h AES-256-GCM sealed idempotency record when idempotencyKey is provided.
func (s *FileStore) Checkout(
	ctx context.Context,
	cartID string,
	idempotencyKey string,
	req domain.CheckoutRequest,
	sealKey [32]byte,
) (domain.CheckoutResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return domain.CheckoutResult{}, err
		}
	}
	if strings.TrimSpace(cartID) == "" {
		return domain.CheckoutResult{}, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "cart session is required")
	}
	if err := domain.ValidateIdempotencyKey(idempotencyKey); err != nil {
		return domain.CheckoutResult{}, err
	}
	cleanReq, err := domain.ValidateCheckoutRequest(req)
	if err != nil {
		return domain.CheckoutResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	cart, hasCart := s.state.Carts[cartID]
	if hasCart && now.Sub(cart.UpdatedAt) > cartTTL {
		hasCart = false
	}

	var scopeKey, payloadHash, requestHash string
	if idempotencyKey != "" {
		scopeKey = computeScopeKey(cartID, idempotencyKey)
		payloadHash = computeCheckoutPayloadHash(cleanReq)
		if hasCart && len(cart.Items) > 0 {
			requestHash = computeCheckoutRequestHash(payloadHash, cart.Items)
		}

		if rec, ok := s.state.Idempotency[scopeKey]; ok && !now.After(rec.ExpiresAt) {
			if hasCart && len(cart.Items) > 0 {
				if rec.RequestHash != requestHash {
					return domain.CheckoutResult{}, domain.NewError(domain.ErrIdempotencyConflict, "ERR_IDEMPOTENCY_CONFLICT", "idempotency key already used with a different checkout request")
				}
			} else {
				if rec.PayloadHash != payloadHash {
					return domain.CheckoutResult{}, domain.NewError(domain.ErrIdempotencyConflict, "ERR_IDEMPOTENCY_CONFLICT", "idempotency key already used with a different checkout payload")
				}
			}

			existingOrd, ordOK := s.state.Orders[rec.OrderID]
			if !ordOK {
				return domain.CheckoutResult{}, domain.NewError(domain.ErrIdempotencyConflict, "ERR_IDEMPOTENCY_CONFLICT", "idempotent order record unavailable")
			}
			lookupToken, err := unsealToken(sealKey, scopeKey, rec.SealedLookupToken)
			if err != nil {
				return domain.CheckoutResult{}, fmt.Errorf("unseal idempotent lookup token: %w", err)
			}
			return domain.CheckoutResult{
				Order:            cloneOrder(existingOrd),
				Receipt:          domain.BuildOrderReceipt(existingOrd),
				LookupToken:      lookupToken,
				IdempotentReplay: true,
			}, nil
		}
	}

	if !hasCart || len(cart.Items) == 0 {
		return domain.CheckoutResult{}, domain.NewError(domain.ErrCartEmpty, "ERR_CART_EMPTY", "cannot checkout an empty cart")
	}

	// Pre-check ALL items before mutating any state.
	orderItems := make([]domain.OrderItem, 0, len(cart.Items))
	var subtotal int64
	for _, ci := range cart.Items {
		if err := domain.ValidateCartQuantity(ci.Quantity); err != nil {
			return domain.CheckoutResult{}, err
		}
		prod, ok := s.state.Products[ci.ProductID]
		if !ok || !prod.IsPubliclyAvailable() {
			return domain.CheckoutResult{}, domain.Errorf(domain.ErrProductUnavailable, "ERR_PRODUCT_UNAVAILABLE", "product %s is no longer available", ci.ProductID)
		}
		if prod.StockQty < ci.Quantity {
			return domain.CheckoutResult{}, domain.Errorf(domain.ErrInsufficientStock, "ERR_INSUFFICIENT_STOCK", "insufficient stock for %s: %d available, %d requested", prod.Name, prod.StockQty, ci.Quantity)
		}
		lineTotal, err := domain.SafeMul(prod.PriceCents, int64(ci.Quantity))
		if err != nil {
			return domain.CheckoutResult{}, err
		}
		subtotal, err = domain.SafeAdd(subtotal, lineTotal)
		if err != nil {
			return domain.CheckoutResult{}, err
		}
		orderItems = append(orderItems, domain.OrderItem{
			ProductID:      prod.ID,
			SKU:            prod.SKU,
			Name:           prod.Name,
			UnitPriceCents: prod.PriceCents,
			Quantity:       ci.Quantity,
			LineTotalCents: lineTotal,
		})
	}

	shipping := domain.ComputeShippingCents(subtotal)
	total, err := domain.SafeAdd(subtotal, shipping)
	if err != nil {
		return domain.CheckoutResult{}, err
	}

	orderIDHex, err := randomHex(8)
	if err != nil {
		return domain.CheckoutResult{}, fmt.Errorf("generate order id: %w", err)
	}
	orderNumber, err := generateUniqueOrderNumber(now, s.state.Orders)
	if err != nil {
		return domain.CheckoutResult{}, fmt.Errorf("generate order number: %w", err)
	}
	lookupToken, lookupTokenHash, err := generateLookupToken()
	if err != nil {
		return domain.CheckoutResult{}, fmt.Errorf("generate lookup token: %w", err)
	}
	payHex, err := randomHex(6)
	if err != nil {
		return domain.CheckoutResult{}, fmt.Errorf("generate payment ref: %w", err)
	}
	paymentRef := "pay_sim_" + payHex
	if cleanReq.PaymentMethod == domain.PaymentMethodCardSim {
		paymentRef += "_" + cleanReq.CardLast4
	}

	staged := cloneState(s.state)
	// Deduct stock atomically inside staged state.
	for _, item := range orderItems {
		prod := staged.Products[item.ProductID]
		prod.StockQty -= item.Quantity
		prod.UpdatedAt = now
		staged.Products[item.ProductID] = prod
	}

	ord := domain.Order{
		ID:              "ord_" + orderIDHex,
		OrderNumber:     orderNumber,
		LookupTokenHash: lookupTokenHash,
		Status:          domain.OrderStatusPending,
		PaymentStatus:   domain.PaymentStatusAuthorized,
		PaymentRef:      paymentRef,
		Customer: domain.CustomerInfo{
			FullName:    cleanReq.FullName,
			Email:       cleanReq.Email,
			Phone:       cleanReq.Phone,
			AddressLine: cleanReq.AddressLine,
			City:        cleanReq.City,
			PostalCode:  cleanReq.PostalCode,
			Notes:       cleanReq.Notes,
		},
		IdempotencyKey: idempotencyKey,
		Items:          orderItems,
		SubtotalCents:  subtotal,
		ShippingCents:  shipping,
		TotalCents:     total,
		StatusHistory: []domain.StatusEvent{
			{
				Status: domain.OrderStatusPending,
				Note:   "Order placed",
				At:     now,
				Actor:  "customer",
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	staged.Orders[ord.ID] = ord
	delete(staged.Carts, cartID)

	if idempotencyKey != "" {
		sealed, err := sealToken(sealKey, scopeKey, lookupToken)
		if err != nil {
			return domain.CheckoutResult{}, fmt.Errorf("seal idempotent lookup token: %w", err)
		}
		staged.Idempotency[scopeKey] = IdempotencyRecord{
			ScopeKey:          scopeKey,
			PayloadHash:       payloadHash,
			RequestHash:       requestHash,
			OrderID:           ord.ID,
			SealedLookupToken: sealed,
			CreatedAt:         now,
			ExpiresAt:         now.Add(idempotencyTTL),
		}
	}

	if err := s.commitLocked(staged, now); err != nil {
		return domain.CheckoutResult{}, err
	}

	return domain.CheckoutResult{
		Order:            cloneOrder(ord),
		Receipt:          domain.BuildOrderReceipt(ord),
		LookupToken:      lookupToken,
		IdempotentReplay: false,
	}, nil
}

// LookupOrder performs constant-time verification of (orderNumber, lookupToken) and returns a sanitized receipt.
func (s *FileStore) LookupOrder(orderNumber, lookupToken string) (domain.OrderReceipt, error) {
	providedHash := sha256.Sum256([]byte(lookupToken))
	normNum := strings.ToUpper(strings.TrimSpace(orderNumber))

	s.mu.RLock()
	defer s.mu.RUnlock()

	var matched *domain.Order
	for _, ord := range s.state.Orders {
		if strings.ToUpper(ord.OrderNumber) == normNum {
			o := ord
			matched = &o
			break
		}
	}

	var dummyDigest [32]byte
	targetDigest := dummyDigest[:]
	validDigest := false
	if matched != nil {
		if decoded, err := hex.DecodeString(matched.LookupTokenHash); err == nil && len(decoded) == 32 {
			targetDigest = decoded
			validDigest = true
		}
	}

	cmp := subtle.ConstantTimeCompare(providedHash[:], targetDigest)
	if matched == nil || !validDigest || lookupToken == "" || cmp != 1 {
		return domain.OrderReceipt{}, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found")
	}

	return domain.BuildOrderReceipt(*matched), nil
}

// ListOrders returns admin order views filtered and sorted newest-first.
func (s *FileStore) ListOrders(filter domain.OrderFilter) []domain.AdminOrderView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	statusFilter := strings.TrimSpace(filter.Status)
	q := strings.ToLower(strings.TrimSpace(filter.Query))

	out := make([]domain.AdminOrderView, 0, len(s.state.Orders))
	for _, ord := range s.state.Orders {
		if statusFilter != "" && string(ord.Status) != statusFilter {
			continue
		}
		if q != "" && !matchesOrderQuery(ord, q) {
			continue
		}
		out = append(out, ord.ToAdminView())
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// GetOrder returns a single admin order view by ID.
func (s *FileStore) GetOrder(id string) (domain.AdminOrderView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ord, ok := s.state.Orders[id]
	if !ok {
		return domain.AdminOrderView{}, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found")
	}
	return ord.ToAdminView(), nil
}

// TransitionOrderStatus enforces the order FSM and atomically restores stock on cancellation.
func (s *FileStore) TransitionOrderStatus(orderID string, nextStatus domain.OrderStatus, note string, actor string) (domain.AdminOrderView, error) {
	cleanNote, err := domain.ValidateStatusNote(note)
	if err != nil {
		return domain.AdminOrderView{}, err
	}
	if strings.TrimSpace(actor) == "" {
		actor = "admin"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ord, ok := s.state.Orders[orderID]
	if !ok {
		return domain.AdminOrderView{}, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found")
	}
	if err := domain.ValidateOrderTransition(ord.Status, nextStatus); err != nil {
		return domain.AdminOrderView{}, err
	}

	now := s.now()
	staged := cloneState(s.state)
	stagedOrd := cloneOrder(ord)
	stagedOrd.Status = nextStatus
	stagedOrd.UpdatedAt = now
	stagedOrd.StatusHistory = append(stagedOrd.StatusHistory, domain.StatusEvent{
		Status: nextStatus,
		Note:   cleanNote,
		At:     now,
		Actor:  actor,
	})

	if nextStatus == domain.OrderStatusCancelled {
		stagedOrd.PaymentStatus = domain.PaymentStatusRefunded
		for _, item := range stagedOrd.Items {
			if prod, exists := staged.Products[item.ProductID]; exists {
				prod.StockQty += item.Quantity
				if prod.StockQty > domain.MaxStockQty {
					prod.StockQty = domain.MaxStockQty
				}
				prod.UpdatedAt = now
				staged.Products[item.ProductID] = prod
			}
		}
	}

	staged.Orders[orderID] = stagedOrd
	if err := s.commitLocked(staged, now); err != nil {
		return domain.AdminOrderView{}, err
	}
	return stagedOrd.ToAdminView(), nil
}

// GetDashboardMetrics computes real-time store KPIs for the admin dashboard.
func (s *FileStore) GetDashboardMetrics() domain.DashboardMetrics {
	s.mu.RLock()
	defer s.mu.RUnlock()

	byStatus := map[domain.OrderStatus]int{
		domain.OrderStatusPending:   0,
		domain.OrderStatusConfirmed: 0,
		domain.OrderStatusPreparing: 0,
		domain.OrderStatusShipped:   0,
		domain.OrderStatusDelivered: 0,
		domain.OrderStatusCancelled: 0,
	}

	var revenue int64
	for _, ord := range s.state.Orders {
		byStatus[ord.Status]++
		if ord.Status != domain.OrderStatusCancelled {
			revenue += ord.TotalCents
		}
	}

	activeProducts := 0
	lowStockProducts := 0
	for _, p := range s.state.Products {
		if p.Active && !p.Archived {
			activeProducts++
			if p.StockQty <= domain.LowStockThreshold {
				lowStockProducts++
			}
		}
	}

	return domain.DashboardMetrics{
		RevenueCents:     revenue,
		TotalOrders:      len(s.state.Orders),
		OrdersByStatus:   byStatus,
		ActiveProducts:   activeProducts,
		LowStockProducts: lowStockProducts,
	}
}

func (s *FileStore) commitLocked(staged StoreState, now time.Time) error {
	pruneState(&staged, now)
	if err := s.writeState(staged); err != nil {
		return err
	}
	s.state = staged
	return nil
}

func (s *FileStore) writeState(state StoreState) error {
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("marshal store state: %w", err)
	}
	sum := sha256.Sum256(stateBytes)
	env := storeEnvelope{
		Version:  envelopeVersion,
		Checksum: hex.EncodeToString(sum[:]),
		State:    json.RawMessage(stateBytes),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal store envelope: %w", err)
	}

	suffix, err := randomHex(8)
	if err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	tmpPath := fmt.Sprintf("%s.tmp.%s", s.dataFile, suffix)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp store file: %w", err)
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(envBytes); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp store file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp store file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp store file: %w", err)
	}

	var renameErr error
	for attempt := 0; attempt < maxRenameAttempt; attempt++ {
		renameErr = os.Rename(tmpPath, s.dataFile)
		if renameErr == nil {
			renamed = true
			return nil
		}
		if attempt < len(renameBackoffs) {
			time.Sleep(renameBackoffs[attempt])
		}
	}
	return fmt.Errorf("rename store file after %d attempts: %w", maxRenameAttempt, renameErr)
}

func (s *FileStore) buildCartViewLocked(state StoreState, cartID string, now time.Time) domain.CartView {
	view := domain.CartView{
		Items: []domain.CartLineView{},
	}
	if strings.TrimSpace(cartID) == "" {
		return view
	}
	cart, ok := state.Carts[cartID]
	if !ok || now.Sub(cart.UpdatedAt) > cartTTL || len(cart.Items) == 0 {
		return view
	}

	allAvailable := true
	var subtotal int64
	var itemCount int

	for _, ci := range cart.Items {
		itemCount += ci.Quantity
		prod, exists := state.Products[ci.ProductID]
		if !exists || !prod.IsPubliclyAvailable() {
			allAvailable = false
			name := "Unavailable Item"
			sku := ""
			slug := ""
			cat := ""
			if exists {
				name = prod.Name
				sku = prod.SKU
				slug = prod.Slug
				cat = prod.Category
			}
			view.Items = append(view.Items, domain.CartLineView{
				ProductID:         ci.ProductID,
				SKU:               sku,
				Slug:              slug,
				Name:              name,
				Category:          cat,
				Quantity:          ci.Quantity,
				UnitPriceCents:    0,
				LineTotalCents:    0,
				AvailableStock:    0,
				InStock:           false,
				Active:            false,
				Available:         false,
				UnavailableReason: domain.UnavailableReasonProduct,
			})
			continue
		}

		lineTotal, err := domain.SafeMul(prod.PriceCents, int64(ci.Quantity))
		if err != nil {
			allAvailable = false
			view.Items = append(view.Items, domain.CartLineView{
				ProductID:         prod.ID,
				SKU:               prod.SKU,
				Slug:              prod.Slug,
				Name:              prod.Name,
				Category:          prod.Category,
				Quantity:          ci.Quantity,
				UnitPriceCents:    prod.PriceCents,
				LineTotalCents:    0,
				AvailableStock:    prod.StockQty,
				InStock:           false,
				Active:            true,
				Available:         false,
				UnavailableReason: domain.UnavailableReasonOverflow,
			})
			continue
		}

		inStock := prod.StockQty >= ci.Quantity
		available := inStock
		reason := ""
		if !inStock {
			allAvailable = false
			reason = domain.UnavailableReasonStock
		}

		nextSubtotal, addErr := domain.SafeAdd(subtotal, lineTotal)
		if addErr != nil {
			allAvailable = false
			available = false
			reason = domain.UnavailableReasonOverflow
		} else {
			subtotal = nextSubtotal
		}

		view.Items = append(view.Items, domain.CartLineView{
			ProductID:         prod.ID,
			SKU:               prod.SKU,
			Slug:              prod.Slug,
			Name:              prod.Name,
			Category:          prod.Category,
			Quantity:          ci.Quantity,
			UnitPriceCents:    prod.PriceCents,
			LineTotalCents:    lineTotal,
			AvailableStock:    prod.StockQty,
			InStock:           inStock,
			Active:            true,
			Available:         available,
			UnavailableReason: reason,
		})
	}

	shipping := domain.ComputeShippingCents(subtotal)
	total, err := domain.SafeAdd(subtotal, shipping)
	if err != nil {
		allAvailable = false
		total = subtotal
	}
	var freeRemaining int64
	if subtotal > 0 && subtotal < domain.FreeShippingThresholdCents {
		freeRemaining = domain.FreeShippingThresholdCents - subtotal
	}

	view.ItemCount = itemCount
	view.SubtotalCents = subtotal
	view.ShippingCents = shipping
	view.TotalCents = total
	view.FreeShippingRemainingCents = freeRemaining
	view.CheckoutReady = len(view.Items) > 0 && allAvailable
	return view
}

func pruneState(state *StoreState, now time.Time) {
	ensureNonNilMaps(state)
	for id, c := range state.Carts {
		if len(c.Items) == 0 || now.Sub(c.UpdatedAt) > cartTTL {
			delete(state.Carts, id)
		}
	}
	if len(state.Carts) > MaxPersistedCarts {
		evictOldestCarts(state, len(state.Carts)-MaxPersistedCarts, "")
	}
	for k, rec := range state.Idempotency {
		if now.After(rec.ExpiresAt) || now.Sub(rec.CreatedAt) > idempotencyTTL {
			delete(state.Idempotency, k)
		}
	}
}

func evictOldestCarts(state *StoreState, count int, preserveCartID string) {
	if count <= 0 || len(state.Carts) == 0 {
		return
	}
	type cartAge struct {
		id        string
		updatedAt time.Time
	}
	candidates := make([]cartAge, 0, len(state.Carts))
	for id, c := range state.Carts {
		if id == preserveCartID {
			continue
		}
		candidates = append(candidates, cartAge{id: id, updatedAt: c.UpdatedAt})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].updatedAt.Equal(candidates[j].updatedAt) {
			return candidates[i].updatedAt.Before(candidates[j].updatedAt)
		}
		return candidates[i].id < candidates[j].id
	})
	for i := 0; i < count && i < len(candidates); i++ {
		delete(state.Carts, candidates[i].id)
	}
}

func ensureNonNilMaps(state *StoreState) {
	if state.Products == nil {
		state.Products = make(map[string]domain.Product)
	}
	if state.Carts == nil {
		state.Carts = make(map[string]domain.Cart)
	}
	if state.Orders == nil {
		state.Orders = make(map[string]domain.Order)
	}
	if state.Idempotency == nil {
		state.Idempotency = make(map[string]IdempotencyRecord)
	}
}

func cloneState(src StoreState) StoreState {
	dst := StoreState{
		Products:    make(map[string]domain.Product, len(src.Products)),
		Carts:       make(map[string]domain.Cart, len(src.Carts)),
		Orders:      make(map[string]domain.Order, len(src.Orders)),
		Idempotency: make(map[string]IdempotencyRecord, len(src.Idempotency)),
	}
	for k, p := range src.Products {
		dst.Products[k] = cloneProduct(p)
	}
	for k, c := range src.Carts {
		items := make([]domain.CartItem, len(c.Items))
		copy(items, c.Items)
		c.Items = items
		dst.Carts[k] = c
	}
	for k, o := range src.Orders {
		dst.Orders[k] = cloneOrder(o)
	}
	for k, r := range src.Idempotency {
		dst.Idempotency[k] = r
	}
	return dst
}

func cloneProduct(p domain.Product) domain.Product {
	p.Specs = maps.Clone(p.Specs)
	return p
}

func cloneOrder(o domain.Order) domain.Order {
	items := make([]domain.OrderItem, len(o.Items))
	copy(items, o.Items)
	o.Items = items
	hist := make([]domain.StatusEvent, len(o.StatusHistory))
	copy(hist, o.StatusHistory)
	o.StatusHistory = hist
	return o
}

func matchesProductQuery(p domain.Product, q string) bool {
	return strings.Contains(strings.ToLower(p.Name), q) ||
		strings.Contains(strings.ToLower(p.SKU), q) ||
		strings.Contains(strings.ToLower(p.Description), q) ||
		strings.Contains(strings.ToLower(p.Category), q)
}

func matchesOrderQuery(o domain.Order, q string) bool {
	return strings.Contains(strings.ToLower(o.OrderNumber), q) ||
		strings.Contains(strings.ToLower(o.Customer.FullName), q) ||
		strings.Contains(strings.ToLower(o.Customer.Email), q) ||
		strings.Contains(strings.ToLower(o.Customer.City), q)
}

func sortProducts(items []domain.Product, sortMode string) {
	sort.Slice(items, func(i, j int) bool {
		switch sortMode {
		case "price_asc":
			if items[i].PriceCents != items[j].PriceCents {
				return items[i].PriceCents < items[j].PriceCents
			}
		case "price_desc":
			if items[i].PriceCents != items[j].PriceCents {
				return items[i].PriceCents > items[j].PriceCents
			}
		case "name_asc":
			li := strings.ToLower(items[i].Name)
			lj := strings.ToLower(items[j].Name)
			if li != lj {
				return li < lj
			}
		}
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.Before(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func generateLookupToken() (token string, hashHex string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func generateUniqueOrderNumber(now time.Time, existing map[string]domain.Order) (string, error) {
	prefix := "RC-" + now.UTC().Format("20060102") + "-"
	for attempt := 0; attempt < 16; attempt++ {
		h, err := randomHex(3)
		if err != nil {
			return "", err
		}
		candidate := prefix + strings.ToUpper(h)
		collision := false
		for _, ord := range existing {
			if ord.OrderNumber == candidate {
				collision = true
				break
			}
		}
		if !collision {
			return candidate, nil
		}
	}
	return "", errors.New("unable to generate unique order number")
}

func computeScopeKey(cartID, idempotencyKey string) string {
	h := sha256.New()
	h.Write([]byte(cartID))
	h.Write([]byte{0})
	h.Write([]byte(idempotencyKey))
	return hex.EncodeToString(h.Sum(nil))
}

func computeCheckoutPayloadHash(req domain.CheckoutRequest) string {
	b, _ := json.Marshal(req)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func computeCheckoutRequestHash(payloadHash string, items []domain.CartItem) string {
	sorted := make([]domain.CartItem, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ProductID < sorted[j].ProductID
	})
	b, _ := json.Marshal(sorted)
	h := sha256.New()
	h.Write([]byte(payloadHash))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func sealToken(sealKey [32]byte, scopeKey, plaintext string) (string, error) {
	block, err := aes.NewCipher(sealKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(scopeKey))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func unsealToken(sealKey [32]byte, scopeKey, encoded string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(sealKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("sealed token too short")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], []byte(scopeKey))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
