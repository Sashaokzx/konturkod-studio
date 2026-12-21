package httpapi

import (
	"net/http"
	"strings"

	"roastcraft/internal/auth"
	"roastcraft/internal/domain"
)

type addCartItemRequest struct {
	ProductID string `json:"product_id"`
	Quantity  int    `json:"quantity"`
}

type patchCartItemRequest struct {
	Quantity *int `json:"quantity"`
}

func (s *Server) handleGetCart(w http.ResponseWriter, r *http.Request) {
	var view domain.CartView
	if tok, ok := s.auth.CartTokenFromRequest(r); ok {
		view = s.store.GetCartView(auth.HashCartToken(tok))
	} else {
		view = domain.CartView{Items: []domain.CartLineView{}}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cart": view,
	})
}

func (s *Server) handleAddCartItem(w http.ResponseWriter, r *http.Request, cartID string) {
	var req addCartItemRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}

	productID := strings.TrimSpace(req.ProductID)
	if productID == "" {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "product_id is required"))
		return
	}

	view, err := s.store.AddCartItem(cartID, productID, req.Quantity)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cart": view,
	})
}

func (s *Server) handlePatchCartItem(w http.ResponseWriter, r *http.Request, cartID string) {
	productID := strings.TrimSpace(r.PathValue("productID"))
	if productID == "" {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "productID is required"))
		return
	}

	var req patchCartItemRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.Quantity == nil {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "quantity is required"))
		return
	}

	view, err := s.store.SetCartItemQuantity(cartID, productID, *req.Quantity)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cart": view,
	})
}

func (s *Server) handleDeleteCartItem(w http.ResponseWriter, r *http.Request, cartID string) {
	productID := strings.TrimSpace(r.PathValue("productID"))
	if productID == "" {
		s.writeError(w, r, domain.NewError(domain.ErrInvalidInput, "ERR_INVALID_INPUT", "productID is required"))
		return
	}

	view, err := s.store.RemoveCartItem(cartID, productID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cart": view,
	})
}

func (s *Server) handleClearCart(w http.ResponseWriter, r *http.Request, cartID string) {
	if err := s.store.ClearCart(cartID); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cart": s.store.GetCartView(cartID),
	})
}
