package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"roastcraft/internal/auth"
	"roastcraft/internal/domain"
)

type adminLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

type orderStatusUpdateRequest struct {
	Status domain.OrderStatus `json:"status"`
	Note   string             `json:"note"`
}

type adminDashboardResponse struct {
	domain.DashboardMetrics
	LowStockItems []domain.Product `json:"low_stock_items"`
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if err := auth.ValidateRequestOrigin(r); err != nil {
		s.writeError(w, r, err)
		return
	}

	csrfOK := false
	if sess, ok := s.auth.AuthenticateAdminRequest(r); ok && sess != nil {
		if adminTok, tokOK := s.auth.AdminTokenFromRequest(r); tokOK {
			if s.auth.VerifyCSRF(r, auth.ScopeAdmin, adminTok) == nil {
				csrfOK = true
			}
		}
	}
	if !csrfOK {
		if cartTok, tokOK := s.auth.CartTokenFromRequest(r); tokOK {
			if s.auth.VerifyCSRF(r, auth.ScopeCart, cartTok) == nil {
				csrfOK = true
			}
		}
	}
	if !csrfOK {
		s.writeError(w, r, auth.ErrCSRFFailed)
		return
	}

	var req adminLoginRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" || len(username) > 128 || len(req.Password) > 256 {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "username and password are required"))
		return
	}

	newCSRF, retryAfter, err := s.auth.LoginAdminWithTOTP(w, r, username, req.Password, req.TOTPCode)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			s.audit.Record(r, "danger", "admin.login.rate_limited", username, "Блокировка перебора паролей (429)")
			s.writeError(w, r, &apiError{
				Status:     http.StatusTooManyRequests,
				Code:       "ERR_RATE_LIMITED",
				Message:    "too many failed login attempts; please wait before retrying",
				RetryAfter: retryAfter,
			})
			return
		}
		s.audit.Record(r, "warn", "admin.login.failed", username, "Неверный логин, пароль или 2FA-код")
		s.writeError(w, r, err)
		return
	}

	s.audit.Record(r, "info", "admin.login.success", s.cfg.AdminUser, "Успешный вход в панель управления")
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      s.cfg.AdminUser,
		"csrf_token":    newCSRF,
	})
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request, sess *auth.AdminSession) {
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	s.auth.LogoutAdmin(w, r)
	s.audit.Record(r, "info", "admin.logout", actor, "Завершение текущей сессии")
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": false,
	})
}

func (s *Server) handleAdminLogoutAll(w http.ResponseWriter, r *http.Request, sess *auth.AdminSession) {
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	revoked := s.auth.LogoutAllAdmin(w, r)
	s.audit.Record(r, "warn", "admin.logout_all", actor, fmt.Sprintf("Принудительно завершены все сессии (%d)", revoked))
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":    false,
		"revoked_sessions": revoked,
	})
}

func (s *Server) handleAdminHoneypot(w http.ResponseWriter, r *http.Request) {
	s.audit.Record(r, "danger", "honeypot.admin_probe", "anonymous", "Сканирование скрытого/предсказуемого пути "+r.URL.Path)
	http.NotFound(w, r)
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	metrics := s.store.GetDashboardMetrics()
	all := s.store.ListAllProducts()
	lowStock := make([]domain.Product, 0)
	for _, p := range all {
		if p.Active && !p.Archived && p.StockQty <= domain.LowStockThreshold {
			lowStock = append(lowStock, p)
		}
	}
	writeJSON(w, http.StatusOK, adminDashboardResponse{
		DashboardMetrics: metrics,
		LowStockItems:    lowStock,
	})
}

func (s *Server) handleAdminListProducts(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	products := s.store.ListAllProducts()
	if products == nil {
		products = []domain.Product{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"products": products,
		"total":    len(products),
	})
}

func (s *Server) handleAdminCreateProduct(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	var in domain.ProductInput
	if err := decodeStrictJSON(w, r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	prod, err := s.store.CreateProduct(in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"product": prod,
	})
}

func (s *Server) handleAdminUpdateProduct(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found"))
		return
	}
	var in domain.ProductInput
	if err := decodeStrictJSON(w, r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	prod, err := s.store.UpdateProduct(id, in)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"product": prod,
	})
}

func (s *Server) handleAdminPatchProduct(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found"))
		return
	}
	var patch domain.ProductPatch
	if err := decodeStrictJSON(w, r, &patch); err != nil {
		s.writeError(w, r, err)
		return
	}
	prod, err := s.store.PatchProduct(id, patch)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"product": prod,
	})
}

func (s *Server) handleAdminDeleteProduct(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found"))
		return
	}
	archived, err := s.store.DeleteProduct(id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"archived": archived,
		"deleted":  !archived,
	})
}

func (s *Server) handleAdminListOrders(w http.ResponseWriter, r *http.Request, _ *auth.AdminSession) {
	q := r.URL.Query().Get("q")
	if len(q) > 256 {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "search query must be at most 256 characters"))
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !domain.IsValidOrderStatus(domain.OrderStatus(status)) {
		s.writeError(w, r, domain.Errorf(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "unknown order status %q", status))
		return
	}

	orders := s.store.ListOrders(domain.OrderFilter{
		Status: status,
		Query:  q,
	})
	if orders == nil {
		orders = []domain.AdminOrderView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"orders": orders,
		"total":  len(orders),
	})
}

func (s *Server) handleAdminGetOrder(w http.ResponseWriter, r *http.Request, sess *auth.AdminSession) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found"))
		return
	}
	ord, err := s.store.GetOrder(id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	actor := "admin"
	if sess != nil && strings.TrimSpace(sess.Username) != "" {
		actor = sess.Username
	}
	s.audit.Record(r, "info", "admin.order.view", actor, fmt.Sprintf("Просмотр заказа %s", ord.OrderNumber))
	writeJSON(w, http.StatusOK, map[string]any{
		"order": ord,
	})
}

func (s *Server) handleAdminTransitionOrderStatus(w http.ResponseWriter, r *http.Request, sess *auth.AdminSession) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found"))
		return
	}

	var req orderStatusUpdateRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}

	actor := "admin"
	if sess != nil && strings.TrimSpace(sess.Username) != "" {
		actor = sess.Username
	}
	ord, err := s.store.TransitionOrderStatus(id, req.Status, req.Note, actor)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	s.audit.Record(r, "info", "admin.order.status_change", actor, fmt.Sprintf("Заказ %s -> %s", ord.OrderNumber, ord.Status))
	writeJSON(w, http.StatusOK, map[string]any{
		"order": ord,
	})
}

func (s *Server) handleAdminCreateTestOrder(w http.ResponseWriter, r *http.Request, sess *auth.AdminSession) {
	actor := "admin"
	if sess != nil && strings.TrimSpace(sess.Username) != "" {
		actor = sess.Username
	}

	products := s.store.ListPublicProducts(domain.ProductFilter{Sort: "featured"})
	var chosen *domain.Product
	for i := range products {
		if products[i].StockQty > 0 {
			chosen = &products[i]
			break
		}
	}
	if chosen == nil {
		s.writeError(w, r, domain.NewError(domain.ErrInsufficientStock, "ERR_NO_STOCK", "Нет активных услуг со свободными слотами для тест-заказа"))
		return
	}

	tempCartID := auth.HashToken(fmt.Sprintf("admin-test-order-%d", time.Now().UnixNano()))
	if _, err := s.store.AddCartItem(tempCartID, chosen.ID, 1); err != nil {
		s.writeError(w, r, err)
		return
	}

	checkoutReq := domain.CheckoutRequest{
		FullName:       "Тестовый Клиент (Демо)",
		Email:          "demo-client@konturkod.ru",
		Phone:          "+7 999 000-15-20",
		AddressLine:    "https://demo-project.ru · @demo_client",
		City:           "Москва",
		PostalCode:     "101000",
		Notes:          "Тестовый заказ создан из панели управления для проверки статусов и трекера.",
		CardholderName: "Тестовый Клиент",
		PaymentMethod:  domain.PaymentMethodCardSim,
		CardLast4:      "4242",
		PaymentToken:   "admin_test_sim",
	}

	res, err := s.store.Checkout(r.Context(), tempCartID, "", checkoutReq, s.cfg.SealKey)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	s.audit.Record(r, "info", "admin.order.test_created", actor, fmt.Sprintf("Создан тест-заказ %s (%s)", res.Order.OrderNumber, chosen.SKU))
	writeJSON(w, http.StatusCreated, map[string]any{
		"order":        res.Order.ToAdminView(),
		"order_number": res.Order.OrderNumber,
		"lookup_token": res.LookupToken,
	})
}
