package domain

import "time"

const (
	CategoryCoffeeBeans = "websites"
	CategoryBrewingGear = "bots-ai"
	CategoryGrinders    = "design-ui"
	CategoryCareKits    = "infra-security"

	MinQuantity               = 1
	MaxQuantity               = 99
	MaxCartDistinctSKUs       = 50
	MinPriceCents       int64 = 1
	MaxPriceCents       int64 = 100_000_000
	MaxStockQty               = 1_000_000
	LowStockThreshold         = 5

	FreeShippingThresholdCents int64 = 5000
	StandardShippingCents      int64 = 650

	PaymentMethodCardSim   = "card_sim"
	PaymentMethodWalletSim = "wallet_sim"

	PaymentStatusAuthorized = "authorized"
	PaymentStatusCaptured   = "captured"
	PaymentStatusRefunded   = "refunded"

	UnavailableReasonProduct  = "product_unavailable"
	UnavailableReasonStock    = "insufficient_stock"
	UnavailableReasonOverflow = "amount_overflow"
)

// OrderStatus represents a state in the order lifecycle finite state machine.
type OrderStatus string

const (
	OrderStatusPending   OrderStatus = "pending"
	OrderStatusConfirmed OrderStatus = "confirmed"
	OrderStatusPreparing OrderStatus = "preparing"
	OrderStatusShipped   OrderStatus = "shipped"
	OrderStatusDelivered OrderStatus = "delivered"
	OrderStatusCancelled OrderStatus = "cancelled"
)

// Product represents a RoastCraft Supply catalog item.
type Product struct {
	ID          string            `json:"id"`
	SKU         string            `json:"sku"`
	Slug        string            `json:"slug"`
	Name        string            `json:"name"`
	Category    string            `json:"category"`
	Description string            `json:"description"`
	Specs       map[string]string `json:"specs,omitempty"`
	PriceCents  int64             `json:"price_cents"`
	StockQty    int               `json:"stock_qty"`
	Active      bool              `json:"active"`
	Archived    bool              `json:"archived"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// IsPubliclyAvailable reports whether customers can view and purchase the product.
func (p Product) IsPubliclyAvailable() bool {
	return p.Active && !p.Archived
}

// StockBadge returns a storefront slot availability indicator.
func (p Product) StockBadge() string {
	if p.StockQty <= 0 {
		return "Запись закрыта"
	}
	if p.StockQty <= LowStockThreshold {
		return "Мало слотов"
	}
	return "Доступно"
}

// ProductInput carries validated fields for creating or replacing a Product.
type ProductInput struct {
	SKU         string            `json:"sku"`
	Slug        string            `json:"slug"`
	Name        string            `json:"name"`
	Category    string            `json:"category"`
	Description string            `json:"description"`
	Specs       map[string]string `json:"specs,omitempty"`
	PriceCents  int64             `json:"price_cents"`
	StockQty    int               `json:"stock_qty"`
	Active      bool              `json:"active"`
}

// ProductPatch carries optional fields for partial Product updates.
type ProductPatch struct {
	SKU         *string            `json:"sku,omitempty"`
	Slug        *string            `json:"slug,omitempty"`
	Name        *string            `json:"name,omitempty"`
	Category    *string            `json:"category,omitempty"`
	Description *string            `json:"description,omitempty"`
	Specs       *map[string]string `json:"specs,omitempty"`
	PriceCents  *int64             `json:"price_cents,omitempty"`
	StockQty    *int               `json:"stock_qty,omitempty"`
	Active      *bool              `json:"active,omitempty"`
}

// ProductFilter configures public catalog filtering and sorting.
type ProductFilter struct {
	Category string
	Query    string
	Sort     string // "featured", "price_asc", "price_desc", "name_asc"
}

// CartItem stores a single SKU quantity in a persisted server-side cart.
type CartItem struct {
	ProductID string `json:"product_id"`
	Quantity  int    `json:"quantity"`
}

// Cart represents a persisted shopping cart keyed by CartID (SHA-256 of cookie token).
type Cart struct {
	ID        string     `json:"id"`
	Items     []CartItem `json:"items"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// CartLineView is the server-hydrated line item shown to customers.
type CartLineView struct {
	ProductID         string `json:"product_id"`
	SKU               string `json:"sku,omitempty"`
	Slug              string `json:"slug,omitempty"`
	Name              string `json:"name"`
	Category          string `json:"category,omitempty"`
	Quantity          int    `json:"quantity"`
	UnitPriceCents    int64  `json:"unit_price_cents"`
	LineTotalCents    int64  `json:"line_total_cents"`
	AvailableStock    int    `json:"available_stock"`
	InStock           bool   `json:"in_stock"`
	Active            bool   `json:"active"`
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

// CartView is the full server-recomputed shopping cart projection.
type CartView struct {
	Items                      []CartLineView `json:"items"`
	ItemCount                  int            `json:"item_count"`
	SubtotalCents              int64          `json:"subtotal_cents"`
	ShippingCents              int64          `json:"shipping_cents"`
	TotalCents                 int64          `json:"total_cents"`
	FreeShippingRemainingCents int64          `json:"free_shipping_remaining_cents"`
	CheckoutReady              bool           `json:"checkout_ready"`
}

// CustomerInfo stores shipping/contact information on an Order.
type CustomerInfo struct {
	FullName    string `json:"full_name"`
	Email       string `json:"email"`
	Phone       string `json:"phone"`
	AddressLine string `json:"address_line"`
	City        string `json:"city"`
	PostalCode  string `json:"postal_code"`
	Notes       string `json:"notes,omitempty"`
}

// OrderItem is an immutable snapshot of a purchased line item.
type OrderItem struct {
	ProductID      string `json:"product_id"`
	SKU            string `json:"sku"`
	Name           string `json:"name"`
	UnitPriceCents int64  `json:"unit_price_cents"`
	Quantity       int    `json:"quantity"`
	LineTotalCents int64  `json:"line_total_cents"`
}

// StatusEvent records an order state transition.
type StatusEvent struct {
	Status OrderStatus `json:"status"`
	Note   string      `json:"note,omitempty"`
	At     time.Time   `json:"at"`
	Actor  string      `json:"actor,omitempty"`
}

// Order is the authoritative persisted order record.
type Order struct {
	ID              string        `json:"id"`
	OrderNumber     string        `json:"order_number"`
	LookupTokenHash string        `json:"lookup_token_hash"`
	Status          OrderStatus   `json:"status"`
	PaymentStatus   string        `json:"payment_status"`
	PaymentRef      string        `json:"payment_ref"`
	Customer        CustomerInfo  `json:"customer"`
	IdempotencyKey  string        `json:"idempotency_key,omitempty"`
	Items           []OrderItem   `json:"items"`
	SubtotalCents   int64         `json:"subtotal_cents"`
	ShippingCents   int64         `json:"shipping_cents"`
	TotalCents      int64         `json:"total_cents"`
	StatusHistory   []StatusEvent `json:"status_history"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// AdminOrderView omits internal LookupTokenHash while exposing admin management fields.
type AdminOrderView struct {
	ID            string        `json:"id"`
	OrderNumber   string        `json:"order_number"`
	Status        OrderStatus   `json:"status"`
	PaymentStatus string        `json:"payment_status"`
	PaymentRef    string        `json:"payment_ref"`
	Customer      CustomerInfo  `json:"customer"`
	Items         []OrderItem   `json:"items"`
	SubtotalCents int64         `json:"subtotal_cents"`
	ShippingCents int64         `json:"shipping_cents"`
	TotalCents    int64         `json:"total_cents"`
	StatusHistory []StatusEvent `json:"status_history"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// ToAdminView converts an Order into a sanitized AdminOrderView.
func (o Order) ToAdminView() AdminOrderView {
	items := make([]OrderItem, len(o.Items))
	copy(items, o.Items)
	history := make([]StatusEvent, len(o.StatusHistory))
	copy(history, o.StatusHistory)
	return AdminOrderView{
		ID:            o.ID,
		OrderNumber:   o.OrderNumber,
		Status:        o.Status,
		PaymentStatus: o.PaymentStatus,
		PaymentRef:    o.PaymentRef,
		Customer:      o.Customer,
		Items:         items,
		SubtotalCents: o.SubtotalCents,
		ShippingCents: o.ShippingCents,
		TotalCents:    o.TotalCents,
		StatusHistory: history,
		CreatedAt:     o.CreatedAt,
		UpdatedAt:     o.UpdatedAt,
	}
}

// CheckoutRequest is the strictly validated client checkout payload.
type CheckoutRequest struct {
	FullName       string `json:"full_name"`
	Email          string `json:"email"`
	Phone          string `json:"phone"`
	AddressLine    string `json:"address_line"`
	City           string `json:"city"`
	PostalCode     string `json:"postal_code"`
	Notes          string `json:"notes"`
	CardholderName string `json:"cardholder_name"`
	PaymentMethod  string `json:"payment_method"`
	CardLast4      string `json:"card_last4"`
	PaymentToken   string `json:"payment_token"`
}

// CheckoutResult is returned by FileStore.Checkout.
type CheckoutResult struct {
	Order            Order        `json:"-"`
	Receipt          OrderReceipt `json:"receipt"`
	LookupToken      string       `json:"lookup_token"`
	IdempotentReplay bool         `json:"idempotent_replay"`
}

// OrderReceiptItem is a customer-safe order line item.
type OrderReceiptItem struct {
	SKU            string `json:"sku"`
	Name           string `json:"name"`
	UnitPriceCents int64  `json:"unit_price_cents"`
	Quantity       int    `json:"quantity"`
	LineTotalCents int64  `json:"line_total_cents"`
}

// OrderReceiptEvent is a customer-safe status timeline event (without internal actor/note).
type OrderReceiptEvent struct {
	Status OrderStatus `json:"status"`
	At     time.Time   `json:"at"`
}

// OrderReceipt is the sanitized customer-safe order lookup response.
type OrderReceipt struct {
	OrderNumber        string              `json:"order_number"`
	Status             OrderStatus         `json:"status"`
	PaymentStatus      string              `json:"payment_status"`
	Items              []OrderReceiptItem  `json:"items"`
	SubtotalCents      int64               `json:"subtotal_cents"`
	ShippingCents      int64               `json:"shipping_cents"`
	TotalCents         int64               `json:"total_cents"`
	CustomerName       string              `json:"customer_name"`
	MaskedEmail        string              `json:"masked_email"`
	ShippingCity       string              `json:"shipping_city"`
	ShippingPostalCode string              `json:"shipping_postal_code"`
	StatusEvents       []OrderReceiptEvent `json:"status_events"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

// OrderFilter configures admin order listing queries.
type OrderFilter struct {
	Status string
	Query  string
}

// DashboardMetrics summarizes store performance for the admin dashboard.
type DashboardMetrics struct {
	RevenueCents     int64               `json:"revenue_cents"`
	TotalOrders      int                 `json:"total_orders"`
	OrdersByStatus   map[OrderStatus]int `json:"orders_by_status"`
	ActiveProducts   int                 `json:"active_products"`
	LowStockProducts int                 `json:"low_stock_products"`
}
