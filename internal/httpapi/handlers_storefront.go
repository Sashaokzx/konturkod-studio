package httpapi

import (
	"net/http"
	"strings"

	"roastcraft/internal/auth"
	"roastcraft/internal/domain"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleGetCSRF(w http.ResponseWriter, r *http.Request) {
	cartToken, _, _, err := s.auth.EnsureCartSession(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	csrfToken, err := s.auth.EnsureCSRFToken(w, r, auth.ScopeCart, cartToken)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": csrfToken})
}

func (s *Server) handleListProducts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if len(q) > 256 {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "search query must be at most 256 characters"))
		return
	}

	filter := domain.ProductFilter{
		Category: strings.TrimSpace(r.URL.Query().Get("category")),
		Query:    q,
		Sort:     strings.TrimSpace(r.URL.Query().Get("sort")),
	}

	products := s.store.ListPublicProducts(filter)
	if products == nil {
		products = []domain.Product{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"products": products,
		"total":    len(products),
	})
}

func (s *Server) handleGetProduct(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > 128 {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_PRODUCT_NOT_FOUND", "product not found"))
		return
	}
	prod, err := s.store.GetPublicProductByID(id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"product": prod,
	})
}
