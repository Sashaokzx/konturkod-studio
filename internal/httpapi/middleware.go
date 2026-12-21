package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"roastcraft/internal/auth"
	"roastcraft/internal/domain"
)

const (
	bodyLimitSmall int64 = 64 << 10 // 64 KiB for auth/cart/lookup/status
	bodyLimitLarge int64 = 1 << 20  // 1 MiB for product CRUD & checkout

	cspPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

type apiError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *apiError) Error() string {
	return e.Message
}

func (s *Server) withGlobalMiddleware(next http.Handler) http.Handler {
	return s.recoverMiddleware(s.securityHeadersMiddleware(next))
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("http handler panic recovered",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Any("panic", rec),
				)
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeJSON(w, http.StatusInternalServerError, apiErrorEnvelope{
						Error: apiErrorBody{
							Code:    "ERR_INTERNAL",
							Message: "internal server error",
						},
					})
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>Ошибка сервера — КонтурКод</title></head><body><h1>Что-то пошло не так</h1><p>Попробуйте обновить страницу чуть позже.</p></body></html>")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", cspPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if s.cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if s.isAdminRoute(r.URL.Path) {
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("X-Robots-Tag", "noindex, nofollow")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
		}

		if s.isNoStorePath(r.URL.Path) {
			h.Set("Cache-Control", "no-store, private")
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAdminRoute(path string) bool {
	ap := s.cfg.AdminPath
	return ap != "" && (path == ap || strings.HasPrefix(path, ap+"/"))
}

func (s *Server) isNoStorePath(path string) bool {
	ap := s.cfg.AdminPath
	if ap != "" && (path == ap || strings.HasPrefix(path, ap+"/")) {
		return true
	}
	return path == "/admin" ||
		strings.HasPrefix(path, "/admin/") ||
		path == "/api/admin" ||
		strings.HasPrefix(path, "/api/admin/") ||
		path == "/api/orders/lookup" ||
		path == "/api/checkout" ||
		path == "/api/csrf"
}

func withBodyLimit(maxBytes int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next(w, r)
	}
}

// requireCustomerCSRF verifies Origin/Referer and ScopeCart CSRF bound to rc_cart_sid.
func (s *Server) requireCustomerCSRF(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := auth.ValidateRequestOrigin(r); err != nil {
			s.writeError(w, r, err)
			return
		}
		cartToken, ok := s.auth.CartTokenFromRequest(r)
		if !ok {
			s.writeError(w, r, auth.ErrCSRFFailed)
			return
		}
		if err := s.auth.VerifyCSRF(r, auth.ScopeCart, cartToken); err != nil {
			s.writeError(w, r, err)
			return
		}
		next(w, r, auth.HashCartToken(cartToken))
	}
}

// requireAdminAuth requires a valid rc_admin_sid session.
// On unsafe HTTP methods, it strictly requires a ScopeAdmin CSRF token bound to rc_admin_sid
// (never falling back to rc_cart_sid).
func (s *Server) requireAdminAuth(next func(http.ResponseWriter, *http.Request, *auth.AdminSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.auth.AuthenticateAdminRequest(r)
		if !ok {
			s.audit.Record(r, "warn", "admin.auth.denied", "anonymous", "Попытка доступа к API админки без сессии")
			s.writeError(w, r, auth.ErrUnauthorized)
			return
		}

		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			adminToken, tokOK := s.auth.AdminTokenFromRequest(r)
			if !tokOK {
				s.audit.Record(r, "warn", "admin.auth.denied", sess.Username, "Отсутствует токен сессии на мутирующем запросе")
				s.writeError(w, r, auth.ErrUnauthorized)
				return
			}
			if err := s.auth.VerifyCSRF(r, auth.ScopeAdmin, adminToken); err != nil {
				s.audit.Record(r, "danger", "admin.csrf.failed", sess.Username, "Отклонён запрос с невалидным CSRF/Origin")
				s.writeError(w, r, err)
				return
			}
		}

		next(w, r, sess)
	}
}

// decodeStrictJSON enforces application/json Content-Type, MaxBytesReader limits,
// DisallowUnknownFields, and single-object decoding without trailing non-whitespace tokens.
func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return &apiError{
			Status:  http.StatusUnsupportedMediaType,
			Code:    "ERR_UNSUPPORTED_MEDIA_TYPE",
			Message: "Content-Type must be application/json",
		}
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return &apiError{
			Status:  http.StatusUnsupportedMediaType,
			Code:    "ERR_UNSUPPORTED_MEDIA_TYPE",
			Message: "Content-Type must be application/json",
		}
	}

	if r.Body == nil {
		return &apiError{
			Status:  http.StatusBadRequest,
			Code:    "ERR_INVALID_JSON",
			Message: "request body is required",
		}
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return &apiError{
				Status:  http.StatusRequestEntityTooLarge,
				Code:    "ERR_PAYLOAD_TOO_LARGE",
				Message: "request payload exceeds allowed size",
			}
		}
		return &apiError{
			Status:  http.StatusBadRequest,
			Code:    "ERR_INVALID_JSON",
			Message: "malformed JSON or unsupported field in request body",
		}
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return &apiError{
				Status:  http.StatusRequestEntityTooLarge,
				Code:    "ERR_PAYLOAD_TOO_LARGE",
				Message: "request payload exceeds allowed size",
			}
		}
		return &apiError{
			Status:  http.StatusBadRequest,
			Code:    "ERR_INVALID_JSON",
			Message: "unexpected trailing content after JSON payload",
		}
	}

	_ = w
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"ERR_INTERNAL","message":"internal server error"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}

	var ae *apiError
	if errors.As(err, &ae) {
		if ae.RetryAfter > 0 {
			setRetryAfterHeader(w, ae.RetryAfter)
		}
		writeJSON(w, ae.Status, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    ae.Code,
				Message: ae.Message,
			},
		})
		return
	}

	switch {
	case errors.Is(err, auth.ErrRateLimited):
		writeJSON(w, http.StatusTooManyRequests, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    "ERR_RATE_LIMITED",
				Message: "too many requests; please wait and try again",
			},
		})
	case errors.Is(err, auth.ErrUnauthorized), errors.Is(err, auth.ErrInvalidCredentials):
		code := "ERR_UNAUTHORIZED"
		msg := "authentication required"
		if errors.Is(err, auth.ErrInvalidCredentials) {
			code = "ERR_INVALID_CREDENTIALS"
			msg = "invalid username or password"
		}
		writeJSON(w, http.StatusUnauthorized, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    code,
				Message: msg,
			},
		})
	case errors.Is(err, auth.ErrOriginMismatch):
		writeJSON(w, http.StatusForbidden, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    "ERR_ORIGIN_MISMATCH",
				Message: "cross-origin request rejected",
			},
		})
	case errors.Is(err, auth.ErrCSRFFailed):
		writeJSON(w, http.StatusForbidden, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    "ERR_CSRF_FAILED",
				Message: "invalid or missing CSRF token",
			},
		})
	case errors.Is(err, domain.ErrNotFound):
		writeJSON(w, http.StatusNotFound, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    domain.ErrorCode(err),
				Message: domain.SafeMessage(err),
			},
		})
	case errors.Is(err, domain.ErrConflict),
		errors.Is(err, domain.ErrInsufficientStock),
		errors.Is(err, domain.ErrProductUnavailable),
		errors.Is(err, domain.ErrInvalidTransition),
		errors.Is(err, domain.ErrCartEmpty),
		errors.Is(err, domain.ErrCartLimitExceeded),
		errors.Is(err, domain.ErrIdempotencyConflict):
		writeJSON(w, http.StatusConflict, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    domain.ErrorCode(err),
				Message: domain.SafeMessage(err),
			},
		})
	case errors.Is(err, domain.ErrInvalidInput),
		errors.Is(err, domain.ErrInvalidIdempotencyKey),
		errors.Is(err, domain.ErrArithmeticOverflow):
		writeJSON(w, http.StatusBadRequest, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    domain.ErrorCode(err),
				Message: domain.SafeMessage(err),
			},
		})
	default:
		s.logger.Error("unhandled server error",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("error", err.Error()),
		)
		writeJSON(w, http.StatusInternalServerError, apiErrorEnvelope{
			Error: apiErrorBody{
				Code:    "ERR_INTERNAL",
				Message: "internal server error",
			},
		})
	}
}

func setRetryAfterHeader(w http.ResponseWriter, d time.Duration) {
	secs := int(d.Seconds())
	if d%time.Second != 0 {
		secs++
	}
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
}
