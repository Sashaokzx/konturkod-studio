package httpapi

import (
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"roastcraft/internal/auth"
	"roastcraft/internal/config"
	"roastcraft/internal/domain"
	"roastcraft/internal/store"
	"roastcraft/web"
)

// Server wires RoastCraft Supply HTTP routes, security middleware, and embedded templates.
type Server struct {
	cfg       config.Config
	store     *store.FileStore
	auth      *auth.Service
	audit     *AuditLog
	logger    *slog.Logger
	mux       *http.ServeMux
	handler   http.Handler
	staticFS  fs.FS
	templates map[string]*template.Template
}

// NewServer constructs an HTTP server handler implementing all RoastCraft Supply routes.
func NewServer(cfg config.Config, st *store.FileStore, authSvc *auth.Service, logger *slog.Logger) (*Server, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if authSvc == nil {
		return nil, errors.New("auth service is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	tmplFS, err := web.TemplatesFS()
	if err != nil {
		return nil, fmt.Errorf("load embedded templates: %w", err)
	}
	staticFS, err := web.StaticFS()
	if err != nil {
		return nil, fmt.Errorf("load embedded static assets: %w", err)
	}

	templates, err := parseTemplates(tmplFS)
	if err != nil {
		return nil, fmt.Errorf("parse html templates: %w", err)
	}

	safeCfg := config.Config{
		Env:          cfg.Env,
		Addr:         cfg.Addr,
		DataFile:     cfg.DataFile,
		AdminUser:    cfg.AdminUser,
		AdminPath:    cfg.AdminPath,
		SealKey:      cfg.SealKey,
		CookieSecure: cfg.CookieSecure,
		PBKDF2Iters:  cfg.PBKDF2Iters,
	}

	s := &Server{
		cfg:       safeCfg,
		store:     st,
		auth:      authSvc,
		audit:     NewAuditLog(logger),
		logger:    logger,
		mux:       http.NewServeMux(),
		staticFS:  staticFS,
		templates: templates,
	}

	s.registerRoutes()
	s.handler = s.withGlobalMiddleware(s.mux)
	return s, nil
}

// ServeHTTP dispatches HTTP requests through global security middleware and ServeMux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Health & embedded static assets
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /static/", s.handleStatic)

	// Public storefront HTML pages
	s.mux.HandleFunc("GET /{$}", s.handleCatalogPage)
	s.mux.HandleFunc("GET /products/{slug}", s.handleProductPage)
	s.mux.HandleFunc("GET /cart", s.handleCartPage)
	s.mux.HandleFunc("GET /checkout", s.handleCheckoutPage)
	s.mux.HandleFunc("GET /orders/lookup", s.handleOrderLookupPage)

	// Public & customer JSON APIs
	s.mux.HandleFunc("GET /api/csrf", s.handleGetCSRF)
	s.mux.HandleFunc("GET /api/products", s.handleListProducts)
	s.mux.HandleFunc("GET /api/products/{id}", s.handleGetProduct)
	s.mux.HandleFunc("GET /api/cart", s.handleGetCart)
	s.mux.HandleFunc("POST /api/cart/items", withBodyLimit(bodyLimitSmall, s.requireCustomerCSRF(s.handleAddCartItem)))
	s.mux.HandleFunc("PATCH /api/cart/items/{productID}", withBodyLimit(bodyLimitSmall, s.requireCustomerCSRF(s.handlePatchCartItem)))
	s.mux.HandleFunc("DELETE /api/cart/items/{productID}", s.requireCustomerCSRF(s.handleDeleteCartItem))
	s.mux.HandleFunc("DELETE /api/cart", s.requireCustomerCSRF(s.handleClearCart))
	s.mux.HandleFunc("POST /api/checkout", withBodyLimit(bodyLimitLarge, s.requireCustomerCSRF(s.handleCheckout)))
	s.mux.HandleFunc("POST /api/orders/lookup", withBodyLimit(bodyLimitSmall, s.requireCustomerCSRF(s.handleOrderLookup)))

	// Honeypot probes on predictable /admin* routes -> always 404 + logged in security audit
	s.mux.HandleFunc("GET /admin", s.handleAdminHoneypot)
	s.mux.HandleFunc("GET /admin/", s.handleAdminHoneypot)

	// Admin portal HTML pages (hidden behind hashed path prefix; /admin* returns 404)
	ap := s.cfg.AdminPath
	if ap == "" {
		ap = config.DefaultAdminPath
	}
	s.mux.HandleFunc("GET "+ap+"/login", s.handleAdminLoginPage)
	s.mux.HandleFunc("GET "+ap, s.handleAdminDashboardPage)
	s.mux.HandleFunc("GET "+ap+"/{$}", s.handleAdminDashboardPage)
	s.mux.HandleFunc("GET "+ap+"/catalog", s.handleAdminCatalogPage)
	s.mux.HandleFunc("GET "+ap+"/orders", s.handleAdminOrdersPage)

	// Admin JSON APIs
	s.mux.HandleFunc("POST /api/admin/login", withBodyLimit(bodyLimitSmall, s.handleAdminLogin))
	s.mux.HandleFunc("POST /api/admin/logout", withBodyLimit(bodyLimitSmall, s.requireAdminAuth(s.handleAdminLogout)))
	s.mux.HandleFunc("POST /api/admin/logout-all", withBodyLimit(bodyLimitSmall, s.requireAdminAuth(s.handleAdminLogoutAll)))
	s.mux.HandleFunc("GET /api/admin/dashboard", s.requireAdminAuth(s.handleAdminDashboard))
	s.mux.HandleFunc("GET /api/admin/products", s.requireAdminAuth(s.handleAdminListProducts))
	s.mux.HandleFunc("POST /api/admin/products", withBodyLimit(bodyLimitLarge, s.requireAdminAuth(s.handleAdminCreateProduct)))
	s.mux.HandleFunc("PUT /api/admin/products/{id}", withBodyLimit(bodyLimitLarge, s.requireAdminAuth(s.handleAdminUpdateProduct)))
	s.mux.HandleFunc("PATCH /api/admin/products/{id}", withBodyLimit(bodyLimitLarge, s.requireAdminAuth(s.handleAdminPatchProduct)))
	s.mux.HandleFunc("DELETE /api/admin/products/{id}", s.requireAdminAuth(s.handleAdminDeleteProduct))
	s.mux.HandleFunc("GET /api/admin/orders", s.requireAdminAuth(s.handleAdminListOrders))
	s.mux.HandleFunc("POST /api/admin/orders/test", withBodyLimit(bodyLimitSmall, s.requireAdminAuth(s.handleAdminCreateTestOrder)))
	s.mux.HandleFunc("GET /api/admin/orders/{id}", s.requireAdminAuth(s.handleAdminGetOrder))
	s.mux.HandleFunc("PATCH /api/admin/orders/{id}/status", withBodyLimit(bodyLimitSmall, s.requireAdminAuth(s.handleAdminTransitionOrderStatus)))
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	rawPath := strings.TrimPrefix(r.URL.Path, "/static/")
	if rawPath == "" || strings.Contains(rawPath, "\\") || strings.Contains(rawPath, "..") || strings.HasSuffix(rawPath, "/") {
		http.NotFound(w, r)
		return
	}
	clean := path.Clean(rawPath)
	if !fs.ValidPath(clean) || clean == "." {
		http.NotFound(w, r)
		return
	}

	f, err := s.staticFS.Open(clean)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}

	ext := strings.ToLower(path.Ext(clean))
	switch ext {
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".jpg", ".jpeg":
		w.Header().Set("Content-Type", "image/jpeg")
	case ".png":
		w.Header().Set("Content-Type", "image/png")
	case ".webp":
		w.Header().Set("Content-Type", "image/webp")
	default:
		if ct := mime.TypeByExtension(ext); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
	}
	w.Header().Set("Cache-Control", "public, max-age=300")

	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, path.Base(clean), info.ModTime(), rs)
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func parseTemplates(tmplFS fs.FS) (map[string]*template.Template, error) {
	pages := []string{
		"catalog.html",
		"product.html",
		"cart.html",
		"checkout.html",
		"order_lookup.html",
		"admin_login.html",
		"admin_dashboard.html",
		"admin_catalog.html",
		"admin_orders.html",
	}

	funcs := template.FuncMap{
		"formatCents":        formatCents,
		"categoryLabel":      categoryLabel,
		"categoryCode":       categoryCode,
		"statusLabel":        statusLabel,
		"stockBadgeClass":    stockBadgeClass,
		"statusBadgeClass":   statusBadgeClass,
		"statusCount":        statusCount,
		"formatTime":         formatTimeUTC,
		"sortedSpecKeys":     sortedSpecKeys,
		"orderStatusOptions": orderStatusNextOptions,
		"canOrderCancel":     canOrderCancel,
		"subCents": func(a, b int64) int64 {
			return a - b
		},
		"freeShippingPct": freeShippingPct,
	}

	parsed := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(tmplFS, "layout.html", page)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", page, err)
		}
		parsed[page] = t
	}
	return parsed, nil
}

func formatCents(amount int64) string {
	neg := amount < 0
	abs := amount
	if neg {
		abs = -abs
	}
	raw := fmt.Sprintf("%d", abs)
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	n := len(raw)
	for i := 0; i < n; i++ {
		if i > 0 && (n-i)%3 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(raw[i])
	}
	b.WriteString(" ₽")
	return b.String()
}

func categoryLabel(cat string) string {
	switch cat {
	case domain.CategoryCoffeeBeans:
		return "Сайты и лендинги"
	case domain.CategoryBrewingGear:
		return "Боты и ИИ-агенты"
	case domain.CategoryGrinders:
		return "Дизайн и интерфейсы"
	case domain.CategoryCareKits:
		return "Серверы и защита"
	default:
		return cat
	}
}

func categoryCode(cat string) string {
	switch cat {
	case domain.CategoryCoffeeBeans:
		return "web"
	case domain.CategoryBrewingGear:
		return "bot"
	case domain.CategoryGrinders:
		return "ui"
	case domain.CategoryCareKits:
		return "sec"
	default:
		return "web"
	}
}

func statusLabel(st domain.OrderStatus) string {
	switch st {
	case domain.OrderStatusPending:
		return "Новый"
	case domain.OrderStatusConfirmed:
		return "Подтверждён"
	case domain.OrderStatusPreparing:
		return "В работе"
	case domain.OrderStatusShipped:
		return "На проверке"
	case domain.OrderStatusDelivered:
		return "Сдан"
	case domain.OrderStatusCancelled:
		return "Отменён"
	default:
		return string(st)
	}
}

func stockBadgeClass(p domain.Product) string {
	if p.StockQty <= 0 {
		return "badge badge-danger"
	}
	if p.StockQty <= domain.LowStockThreshold {
		return "badge badge-warn"
	}
	return "badge badge-ok"
}

func statusBadgeClass(st domain.OrderStatus) string {
	switch st {
	case domain.OrderStatusPending:
		return "badge badge-warn"
	case domain.OrderStatusConfirmed, domain.OrderStatusPreparing:
		return "badge badge-info"
	case domain.OrderStatusShipped:
		return "badge badge-accent"
	case domain.OrderStatusDelivered:
		return "badge badge-ok"
	case domain.OrderStatusCancelled:
		return "badge badge-danger"
	default:
		return "badge"
	}
}

func statusCount(counts map[domain.OrderStatus]int, status string) int {
	if counts == nil {
		return 0
	}
	return counts[domain.OrderStatus(status)]
}

func formatTimeUTC(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func sortedSpecKeys(specs map[string]string) []string {
	keys := make([]string, 0, len(specs))
	for k := range specs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func orderStatusNextOptions(status domain.OrderStatus) []domain.OrderStatus {
	switch status {
	case domain.OrderStatusPending:
		return []domain.OrderStatus{domain.OrderStatusConfirmed, domain.OrderStatusCancelled}
	case domain.OrderStatusConfirmed:
		return []domain.OrderStatus{domain.OrderStatusPreparing, domain.OrderStatusCancelled}
	case domain.OrderStatusPreparing:
		return []domain.OrderStatus{domain.OrderStatusShipped, domain.OrderStatusCancelled}
	case domain.OrderStatusShipped:
		return []domain.OrderStatus{domain.OrderStatusDelivered}
	default:
		return nil
	}
}

func canOrderCancel(status domain.OrderStatus) bool {
	return status == domain.OrderStatusPending ||
		status == domain.OrderStatusConfirmed ||
		status == domain.OrderStatusPreparing
}

func freeShippingPct(subtotal int64) int {
	if subtotal <= 0 {
		return 0
	}
	if subtotal >= domain.FreeShippingThresholdCents {
		return 100
	}
	pct := int((subtotal * 100) / domain.FreeShippingThresholdCents)
	if pct < 4 {
		return 4
	}
	return pct
}
