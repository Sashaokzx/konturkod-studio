package domain

import (
	"maps"
	"math"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	skuPattern            = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{2,31}$`)
	slugPattern           = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	phonePattern          = regexp.MustCompile(`^[0-9+\-() ]+$`)
	cardLast4Pattern      = regexp.MustCompile(`^[0-9]{4}$`)
	idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	paymentTokenPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,64}$`)

	validCategories = map[string]struct{}{
		CategoryCoffeeBeans: {},
		CategoryBrewingGear: {},
		CategoryGrinders:    {},
		CategoryCareKits:    {},
	}

	validOrderStatuses = map[OrderStatus]struct{}{
		OrderStatusPending:   {},
		OrderStatusConfirmed: {},
		OrderStatusPreparing: {},
		OrderStatusShipped:   {},
		OrderStatusDelivered: {},
		OrderStatusCancelled: {},
	}

	orderTransitions = map[OrderStatus]map[OrderStatus]struct{}{
		OrderStatusPending: {
			OrderStatusConfirmed: {},
			OrderStatusCancelled: {},
		},
		OrderStatusConfirmed: {
			OrderStatusPreparing: {},
			OrderStatusCancelled: {},
		},
		OrderStatusPreparing: {
			OrderStatusShipped:   {},
			OrderStatusCancelled: {},
		},
		OrderStatusShipped: {
			OrderStatusDelivered: {},
		},
		OrderStatusDelivered: {},
		OrderStatusCancelled: {},
	}
)

// SafeMul multiplies two int64 values and returns ErrArithmeticOverflow on overflow.
func SafeMul(a, b int64) (int64, error) {
	if a == 0 || b == 0 {
		return 0, nil
	}
	if (a == -1 && b == math.MinInt64) || (b == -1 && a == math.MinInt64) {
		return 0, NewError(ErrArithmeticOverflow, "ERR_ARITHMETIC_OVERFLOW", "numeric calculation overflow")
	}
	res := a * b
	if res/a != b {
		return 0, NewError(ErrArithmeticOverflow, "ERR_ARITHMETIC_OVERFLOW", "numeric calculation overflow")
	}
	return res, nil
}

// SafeAdd adds two int64 values and returns ErrArithmeticOverflow on overflow.
func SafeAdd(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, NewError(ErrArithmeticOverflow, "ERR_ARITHMETIC_OVERFLOW", "numeric calculation overflow")
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, NewError(ErrArithmeticOverflow, "ERR_ARITHMETIC_OVERFLOW", "numeric calculation overflow")
	}
	return a + b, nil
}

// ComputeShippingCents returns authoritative shipping cost in minor units (USD cents).
func ComputeShippingCents(subtotalCents int64) int64 {
	if subtotalCents <= 0 {
		return 0
	}
	if subtotalCents >= FreeShippingThresholdCents {
		return 0
	}
	return StandardShippingCents
}

// ValidCategories returns a slice of supported product category slugs.
func ValidCategories() []string {
	return []string{
		CategoryCoffeeBeans,
		CategoryBrewingGear,
		CategoryGrinders,
		CategoryCareKits,
	}
}

// IsValidCategory reports whether category is one of the allowed store categories.
func IsValidCategory(category string) bool {
	_, ok := validCategories[category]
	return ok
}

// IsValidOrderStatus reports whether status is a recognized OrderStatus.
func IsValidOrderStatus(status OrderStatus) bool {
	_, ok := validOrderStatuses[status]
	return ok
}

// CanTransitionOrderStatus reports whether transitioning from -> to is permitted by the FSM.
func CanTransitionOrderStatus(from, to OrderStatus) bool {
	next, ok := orderTransitions[from]
	if !ok {
		return false
	}
	_, allowed := next[to]
	return allowed
}

// ValidateOrderTransition checks that target is valid and allowed from current status.
func ValidateOrderTransition(from, to OrderStatus) error {
	if !IsValidOrderStatus(to) {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "unknown order status %q", string(to))
	}
	if !CanTransitionOrderStatus(from, to) {
		return Errorf(ErrInvalidTransition, "ERR_INVALID_TRANSITION", "cannot transition order from %q to %q", string(from), string(to))
	}
	return nil
}

// ValidateCartQuantity enforces per-line quantity bounds (1..99).
func ValidateCartQuantity(qty int) error {
	if qty < MinQuantity || qty > MaxQuantity {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "quantity must be between %d and %d", MinQuantity, MaxQuantity)
	}
	return nil
}

// ValidateIdempotencyKey validates an optional Idempotency-Key header value.
func ValidateIdempotencyKey(key string) error {
	if key == "" {
		return nil
	}
	if !idempotencyKeyPattern.MatchString(key) {
		return NewError(ErrInvalidIdempotencyKey, "ERR_INVALID_IDEMPOTENCY_KEY", "Idempotency-Key must be 1..128 characters matching [A-Za-z0-9._:-]")
	}
	return nil
}

// ValidateStatusNote validates an optional admin status transition note.
func ValidateStatusNote(note string) (string, error) {
	trimmed := strings.TrimSpace(note)
	if utf8.RuneCountInString(trimmed) > 300 {
		return "", NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "status note must be at most 300 characters")
	}
	if hasControlChars(trimmed, false) {
		return "", NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "status note contains invalid control characters")
	}
	return trimmed, nil
}

// ValidateProductInput validates and normalizes a ProductInput for create/update.
func ValidateProductInput(in ProductInput) (ProductInput, error) {
	out := ProductInput{
		SKU:         strings.ToUpper(strings.TrimSpace(in.SKU)),
		Slug:        strings.ToLower(strings.TrimSpace(in.Slug)),
		Name:        strings.TrimSpace(in.Name),
		Category:    strings.TrimSpace(in.Category),
		Description: strings.TrimSpace(in.Description),
		PriceCents:  in.PriceCents,
		StockQty:    in.StockQty,
		Active:      in.Active,
	}

	if err := validateSKU(out.SKU); err != nil {
		return ProductInput{}, err
	}
	if err := validateSlug(out.Slug); err != nil {
		return ProductInput{}, err
	}
	if err := validateSingleLineText("name", out.Name, 2, 120); err != nil {
		return ProductInput{}, err
	}
	if !IsValidCategory(out.Category) {
		return ProductInput{}, Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "invalid category %q", out.Category)
	}
	if err := validateMultiLineText("description", out.Description, 1, 2000); err != nil {
		return ProductInput{}, err
	}
	if out.PriceCents < MinPriceCents || out.PriceCents > MaxPriceCents {
		return ProductInput{}, Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "price_cents must be between %d and %d", MinPriceCents, MaxPriceCents)
	}
	if out.StockQty < 0 || out.StockQty > MaxStockQty {
		return ProductInput{}, Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "stock_qty must be between 0 and %d", MaxStockQty)
	}
	specs, err := validateSpecs(in.Specs)
	if err != nil {
		return ProductInput{}, err
	}
	out.Specs = specs
	return out, nil
}

// ApplyProductPatch validates and applies a partial ProductPatch onto base, returning a normalized ProductInput.
func ApplyProductPatch(base Product, patch ProductPatch) (ProductInput, error) {
	in := ProductInput{
		SKU:         base.SKU,
		Slug:        base.Slug,
		Name:        base.Name,
		Category:    base.Category,
		Description: base.Description,
		Specs:       maps.Clone(base.Specs),
		PriceCents:  base.PriceCents,
		StockQty:    base.StockQty,
		Active:      base.Active,
	}
	if patch.SKU != nil {
		in.SKU = *patch.SKU
	}
	if patch.Slug != nil {
		in.Slug = *patch.Slug
	}
	if patch.Name != nil {
		in.Name = *patch.Name
	}
	if patch.Category != nil {
		in.Category = *patch.Category
	}
	if patch.Description != nil {
		in.Description = *patch.Description
	}
	if patch.Specs != nil {
		in.Specs = *patch.Specs
	}
	if patch.PriceCents != nil {
		in.PriceCents = *patch.PriceCents
	}
	if patch.StockQty != nil {
		in.StockQty = *patch.StockQty
	}
	if patch.Active != nil {
		in.Active = *patch.Active
	}
	return ValidateProductInput(in)
}

// ValidateCheckoutRequest validates and normalizes a CheckoutRequest.
func ValidateCheckoutRequest(req CheckoutRequest) (CheckoutRequest, error) {
	out := CheckoutRequest{
		FullName:       strings.TrimSpace(req.FullName),
		Email:          strings.TrimSpace(req.Email),
		Phone:          strings.TrimSpace(req.Phone),
		AddressLine:    strings.TrimSpace(req.AddressLine),
		City:           strings.TrimSpace(req.City),
		PostalCode:     strings.TrimSpace(req.PostalCode),
		Notes:          strings.TrimSpace(req.Notes),
		CardholderName: strings.TrimSpace(req.CardholderName),
		PaymentMethod:  strings.TrimSpace(req.PaymentMethod),
		CardLast4:      strings.TrimSpace(req.CardLast4),
		PaymentToken:   strings.TrimSpace(req.PaymentToken),
	}

	if err := validateSingleLineText("full_name", out.FullName, 2, 100); err != nil {
		return CheckoutRequest{}, err
	}
	if err := validateEmail(out.Email); err != nil {
		return CheckoutRequest{}, err
	}
	if err := validatePhone(out.Phone); err != nil {
		return CheckoutRequest{}, err
	}
	if err := validateSingleLineText("address_line", out.AddressLine, 4, 200); err != nil {
		return CheckoutRequest{}, err
	}
	if err := validateSingleLineText("city", out.City, 2, 100); err != nil {
		return CheckoutRequest{}, err
	}
	if err := validateSingleLineText("postal_code", out.PostalCode, 3, 20); err != nil {
		return CheckoutRequest{}, err
	}
	if out.Notes != "" {
		if err := validateMultiLineText("notes", out.Notes, 1, 500); err != nil {
			return CheckoutRequest{}, err
		}
	}
	if err := validateSingleLineText("cardholder_name", out.CardholderName, 2, 100); err != nil {
		return CheckoutRequest{}, err
	}

	switch out.PaymentMethod {
	case PaymentMethodCardSim:
		if !cardLast4Pattern.MatchString(out.CardLast4) {
			return CheckoutRequest{}, NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "card_last4 must be exactly 4 digits for card_sim")
		}
	case PaymentMethodWalletSim:
		if out.CardLast4 != "" {
			return CheckoutRequest{}, NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "card_last4 must be empty for wallet_sim")
		}
	default:
		return CheckoutRequest{}, Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "unsupported payment_method %q", out.PaymentMethod)
	}

	if !paymentTokenPattern.MatchString(out.PaymentToken) {
		return CheckoutRequest{}, NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "payment_token must be at most 64 characters matching [A-Za-z0-9._:-]")
	}

	return out, nil
}

// BuildOrderReceipt builds a sanitized customer-safe OrderReceipt from an Order.
func BuildOrderReceipt(o Order) OrderReceipt {
	items := make([]OrderReceiptItem, 0, len(o.Items))
	for _, it := range o.Items {
		items = append(items, OrderReceiptItem{
			SKU:            it.SKU,
			Name:           it.Name,
			UnitPriceCents: it.UnitPriceCents,
			Quantity:       it.Quantity,
			LineTotalCents: it.LineTotalCents,
		})
	}
	events := make([]OrderReceiptEvent, 0, len(o.StatusHistory))
	for _, ev := range o.StatusHistory {
		events = append(events, OrderReceiptEvent{
			Status: ev.Status,
			At:     ev.At,
		})
	}
	return OrderReceipt{
		OrderNumber:        o.OrderNumber,
		Status:             o.Status,
		PaymentStatus:      o.PaymentStatus,
		Items:              items,
		SubtotalCents:      o.SubtotalCents,
		ShippingCents:      o.ShippingCents,
		TotalCents:         o.TotalCents,
		CustomerName:       o.Customer.FullName,
		MaskedEmail:        MaskEmail(o.Customer.Email),
		ShippingCity:       o.Customer.City,
		ShippingPostalCode: o.Customer.PostalCode,
		StatusEvents:       events,
		CreatedAt:          o.CreatedAt,
		UpdatedAt:          o.UpdatedAt,
	}
}

// MaskEmail masks the local-part of an email address for customer-facing receipts.
func MaskEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return "***"
	}
	local := email[:at]
	domainPart := email[at+1:]
	runes := []rune(local)
	if len(runes) <= 1 {
		return "*@" + domainPart
	}
	return string(runes[0]) + "***@" + domainPart
}

func validateSKU(sku string) error {
	if !skuPattern.MatchString(sku) {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "sku must be 3..32 uppercase alphanumeric characters or hyphens")
	}
	return nil
}

func validateSlug(slug string) error {
	if len(slug) < 2 || len(slug) > 120 || !slugPattern.MatchString(slug) {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "slug must be 2..120 lowercase alphanumeric hyphen-separated characters")
	}
	return nil
}

func validateSingleLineText(field, val string, minLen, maxLen int) error {
	if !utf8.ValidString(val) {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s must be valid UTF-8", field)
	}
	if hasControlChars(val, false) {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s contains invalid control characters", field)
	}
	n := utf8.RuneCountInString(val)
	if n < minLen || n > maxLen {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s must be between %d and %d characters", field, minLen, maxLen)
	}
	return nil
}

func validateMultiLineText(field, val string, minLen, maxLen int) error {
	if !utf8.ValidString(val) {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s must be valid UTF-8", field)
	}
	if hasControlChars(val, true) {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s contains invalid control characters", field)
	}
	n := utf8.RuneCountInString(val)
	if n < minLen || n > maxLen {
		return Errorf(ErrInvalidInput, "ERR_INVALID_INPUT", "%s must be between %d and %d characters", field, minLen, maxLen)
	}
	return nil
}

func validateEmail(email string) error {
	if len(email) == 0 || len(email) > 254 {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "email must be between 1 and 254 characters")
	}
	if hasControlChars(email, false) || strings.ContainsAny(email, " \t\r\n<>") {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "email format is invalid")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Name != "" || parsed.Address != email {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "email format is invalid")
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "email format is invalid")
	}
	domainPart := email[at+1:]
	if !strings.Contains(domainPart, ".") || strings.HasPrefix(domainPart, ".") || strings.HasSuffix(domainPart, ".") {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "email domain is invalid")
	}
	return nil
}

func validatePhone(phone string) error {
	n := len(phone)
	if n < 7 || n > 24 || !phonePattern.MatchString(phone) {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "phone must be 7..24 characters matching [0-9+-() ]")
	}
	digits := 0
	for i := 0; i < len(phone); i++ {
		if phone[i] >= '0' && phone[i] <= '9' {
			digits++
		}
	}
	if digits < 7 {
		return NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "phone must contain at least 7 digits")
	}
	return nil
}

func validateSpecs(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > 20 {
		return nil, NewError(ErrInvalidInput, "ERR_INVALID_INPUT", "specs cannot contain more than 20 entries")
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(v)
		if err := validateSingleLineText("specs key", tk, 1, 40); err != nil {
			return nil, err
		}
		if err := validateSingleLineText("specs value", tv, 1, 160); err != nil {
			return nil, err
		}
		out[tk] = tv
	}
	return out, nil
}

func hasControlChars(s string, allowNewlineTab bool) bool {
	for _, r := range s {
		if r == 0 || r == 0x7f {
			return true
		}
		if unicode.IsControl(r) {
			if allowNewlineTab && (r == '\n' || r == '\t' || r == '\r') {
				continue
			}
			return true
		}
	}
	return false
}
