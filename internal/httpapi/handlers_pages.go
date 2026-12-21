package httpapi

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"roastcraft/internal/auth"
	"roastcraft/internal/domain"
)

type pageData struct {
	PageTitle   string
	CurrentPath string
	CSRFToken   string
	CartCount   int
	IsAdminPage bool
	AdminUser   string
	AdminBase   string

	// Catalog page
	Products       []domain.Product
	Categories     []string
	ActiveCategory string
	SearchQuery    string
	SortMode       string

	// Product detail page
	Product         *domain.Product
	RelatedProducts []domain.Product
	NotFound        bool

	// Cart & Checkout pages
	Cart                  domain.CartView
	FreeShippingThreshold int64

	// Order lookup page
	InitialOrderNumber string

	// Admin dashboard
	Metrics        domain.DashboardMetrics
	LowStockItems  []domain.Product
	AuditEvents    []AuditEvent
	ActiveSessions int
	TOTPEnabled    bool

	// Admin orders
	Orders       []domain.AdminOrderView
	StatusFilter string
}

func (s *Server) ensureCustomerPageContext(w http.ResponseWriter, r *http.Request) (cartID string, csrfToken string, cartView domain.CartView, ok bool) {
	cartToken, cid, _, err := s.auth.EnsureCartSession(w, r)
	if err != nil {
		s.writePageError(w, r, err)
		return "", "", domain.CartView{}, false
	}
	csrf, err := s.auth.EnsureCSRFToken(w, r, auth.ScopeCart, cartToken)
	if err != nil {
		s.writePageError(w, r, err)
		return "", "", domain.CartView{}, false
	}
	return cid, csrf, s.store.GetCartView(cid), true
}

func (s *Server) adminBase() string {
	if s.cfg.AdminPath != "" {
		return s.cfg.AdminPath
	}
	return "/ops-9c4e7a2b8f1d"
}

func (s *Server) ensureAdminPageContext(w http.ResponseWriter, r *http.Request) (sess *auth.AdminSession, csrfToken string, ok bool) {
	loginURL := s.adminBase() + "/login"
	adminSess, valid := s.auth.AuthenticateAdminRequest(r)
	if !valid {
		http.Redirect(w, r, loginURL, http.StatusSeeOther)
		return nil, "", false
	}
	adminTok, tokOK := s.auth.AdminTokenFromRequest(r)
	if !tokOK {
		http.Redirect(w, r, loginURL, http.StatusSeeOther)
		return nil, "", false
	}
	csrf, err := s.auth.EnsureCSRFToken(w, r, auth.ScopeAdmin, adminTok)
	if err != nil {
		s.writePageError(w, r, err)
		return nil, "", false
	}
	return adminSess, csrf, true
}

func (s *Server) handleCatalogPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	q := r.URL.Query().Get("q")
	if len(q) > 256 {
		q = q[:256]
	}
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	sortMode := strings.TrimSpace(r.URL.Query().Get("sort"))
	if sortMode == "" {
		sortMode = "featured"
	}

	products := s.store.ListPublicProducts(domain.ProductFilter{
		Category: cat,
		Query:    q,
		Sort:     sortMode,
	})

	s.renderPage(w, r, "catalog.html", http.StatusOK, pageData{
		PageTitle:      "КонтурКод — Каталог IT и digital-услуг",
		CurrentPath:    "/",
		CSRFToken:      csrf,
		CartCount:      cartView.ItemCount,
		Products:       products,
		Categories:     domain.ValidCategories(),
		ActiveCategory: cat,
		SearchQuery:    q,
		SortMode:       sortMode,
	})
}

func (s *Server) handleProductPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	slug := strings.TrimSpace(r.PathValue("slug"))
	prod, err := s.store.GetPublicProductBySlug(slug)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			s.renderPage(w, r, "product.html", http.StatusNotFound, pageData{
				PageTitle:   "Услуга не найдена — КонтурКод",
				CurrentPath: "/products",
				CSRFToken:   csrf,
				CartCount:   cartView.ItemCount,
				NotFound:    true,
			})
			return
		}
		s.writePageError(w, r, err)
		return
	}

	allPublic := s.store.ListPublicProducts(domain.ProductFilter{Sort: "featured"})
	related := make([]domain.Product, 0, 3)
	for _, candidate := range allPublic {
		if candidate.ID == prod.ID {
			continue
		}
		if candidate.Category != prod.Category {
			related = append(related, candidate)
		}
		if len(related) == 3 {
			break
		}
	}

	s.renderPage(w, r, "product.html", http.StatusOK, pageData{
		PageTitle:       prod.Name + " — КонтурКод",
		CurrentPath:     "/products/" + prod.Slug,
		CSRFToken:       csrf,
		CartCount:       cartView.ItemCount,
		Product:         &prod,
		RelatedProducts: related,
	})
}

func (s *Server) handleCartPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	s.renderPage(w, r, "cart.html", http.StatusOK, pageData{
		PageTitle:             "Корзина услуг — КонтурКод",
		CurrentPath:           "/cart",
		CSRFToken:             csrf,
		CartCount:             cartView.ItemCount,
		Cart:                  cartView,
		FreeShippingThreshold: domain.FreeShippingThresholdCents,
	})
}

func (s *Server) handleCheckoutPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	s.renderPage(w, r, "checkout.html", http.StatusOK, pageData{
		PageTitle:             "Оформление заявки — КонтурКод",
		CurrentPath:           "/checkout",
		CSRFToken:             csrf,
		CartCount:             cartView.ItemCount,
		Cart:                  cartView,
		FreeShippingThreshold: domain.FreeShippingThresholdCents,
	})
}

func (s *Server) handleOrderLookupPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	orderNum := strings.TrimSpace(r.URL.Query().Get("order_number"))
	if len(orderNum) > 64 {
		orderNum = ""
	}

	s.renderPage(w, r, "order_lookup.html", http.StatusOK, pageData{
		PageTitle:          "Статус заказа — КонтурКод",
		CurrentPath:        "/orders/lookup",
		CSRFToken:          csrf,
		CartCount:          cartView.ItemCount,
		InitialOrderNumber: orderNum,
	})
}

func (s *Server) handleAdminLoginPage(w http.ResponseWriter, r *http.Request) {
	_, csrf, cartView, ok := s.ensureCustomerPageContext(w, r)
	if !ok {
		return
	}

	ab := s.adminBase()
	s.renderPage(w, r, "admin_login.html", http.StatusOK, pageData{
		PageTitle:   "Вход в панель управления — КонтурКод",
		CurrentPath: ab + "/login",
		CSRFToken:   csrf,
		CartCount:   cartView.ItemCount,
		AdminBase:   ab,
		TOTPEnabled: s.auth.TOTPEnabled(),
	})
}

func (s *Server) handleAdminDashboardPage(w http.ResponseWriter, r *http.Request) {
	sess, csrf, ok := s.ensureAdminPageContext(w, r)
	if !ok {
		return
	}

	metrics := s.store.GetDashboardMetrics()
	all := s.store.ListAllProducts()
	lowStock := make([]domain.Product, 0)
	for _, p := range all {
		if p.Active && !p.Archived && p.StockQty <= domain.LowStockThreshold {
			lowStock = append(lowStock, p)
		}
	}

	ab := s.adminBase()
	s.renderPage(w, r, "admin_dashboard.html", http.StatusOK, pageData{
		PageTitle:      "Панель управления — КонтурКод",
		CurrentPath:    ab,
		CSRFToken:      csrf,
		IsAdminPage:    true,
		AdminUser:      sess.Username,
		AdminBase:      ab,
		Metrics:        metrics,
		LowStockItems:  lowStock,
		AuditEvents:    s.audit.Recent(15),
		ActiveSessions: s.auth.ActiveAdminSessions(),
		TOTPEnabled:    s.auth.TOTPEnabled(),
	})
}

func (s *Server) handleAdminCatalogPage(w http.ResponseWriter, r *http.Request) {
	sess, csrf, ok := s.ensureAdminPageContext(w, r)
	if !ok {
		return
	}

	ab := s.adminBase()
	products := s.store.ListAllProducts()
	s.renderPage(w, r, "admin_catalog.html", http.StatusOK, pageData{
		PageTitle:   "Управление каталогом — КонтурКод",
		CurrentPath: ab + "/catalog",
		CSRFToken:   csrf,
		IsAdminPage: true,
		AdminUser:   sess.Username,
		AdminBase:   ab,
		Products:    products,
		Categories:  domain.ValidCategories(),
	})
}

func (s *Server) handleAdminOrdersPage(w http.ResponseWriter, r *http.Request) {
	sess, csrf, ok := s.ensureAdminPageContext(w, r)
	if !ok {
		return
	}

	status := strings.TrimSpace(r.URL.Query().Get("status"))
	q := r.URL.Query().Get("q")
	if len(q) > 256 {
		q = q[:256]
	}
	orders := s.store.ListOrders(domain.OrderFilter{
		Status: status,
		Query:  q,
	})

	ab := s.adminBase()
	s.renderPage(w, r, "admin_orders.html", http.StatusOK, pageData{
		PageTitle:    "Управление заказами — КонтурКод",
		CurrentPath:  ab + "/orders",
		CSRFToken:    csrf,
		IsAdminPage:  true,
		AdminUser:    sess.Username,
		AdminBase:    ab,
		Orders:       orders,
		StatusFilter: status,
		SearchQuery:  q,
	})
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, name string, status int, data pageData) {
	tmpl, ok := s.templates[name]
	if !ok {
		s.writePageError(w, r, errors.New("template not found"))
		return
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout.html", data); err != nil {
		s.writePageError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (s *Server) writePageError(w http.ResponseWriter, r *http.Request, err error) {
	s.logger.Error("page render error",
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.String("error", err.Error()),
	)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>Ошибка — КонтурКод</title></head><body><h1>Не удалось отобразить страницу</h1><p>Попробуйте обновить страницу чуть позже.</p></body></html>"))
}
