package httpapi

import (
	"net/http"

	"roastcraft/internal/domain"
)

type orderLookupRequest struct {
	OrderNumber string `json:"order_number"`
	LookupToken string `json:"lookup_token"`
}

func (s *Server) handleCheckout(w http.ResponseWriter, r *http.Request, cartID string) {
	var req domain.CheckoutRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}

	idempotencyKey := r.Header.Get("Idempotency-Key")
	res, err := s.store.Checkout(r.Context(), cartID, idempotencyKey, req, s.cfg.SealKey)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	status := http.StatusCreated
	if res.IdempotentReplay {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"order_number":      res.Receipt.OrderNumber,
		"lookup_token":      res.LookupToken,
		"idempotent_replay": res.IdempotentReplay,
		"receipt":           res.Receipt,
	})
}

func (s *Server) handleOrderLookup(w http.ResponseWriter, r *http.Request, _ string) {
	if allowed, retryAfter := s.auth.CheckOrderLookupRateLimit(r); !allowed {
		s.writeError(w, r, &apiError{
			Status:     http.StatusTooManyRequests,
			Code:       "ERR_RATE_LIMITED",
			Message:    "too many order lookup requests; please wait and try again",
			RetryAfter: retryAfter,
		})
		return
	}

	var req orderLookupRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		s.writeError(w, r, err)
		return
	}

	if len(req.OrderNumber) > 64 || len(req.LookupToken) > 256 {
		s.writeError(w, r, domain.NewError(domain.ErrNotFound, "ERR_ORDER_NOT_FOUND", "order not found"))
		return
	}

	receipt, err := s.store.LookupOrder(req.OrderNumber, req.LookupToken)
	if err != nil {
		s.writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"receipt": receipt,
	})
}
