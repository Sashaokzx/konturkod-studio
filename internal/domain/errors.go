package domain

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound              = errors.New("resource not found")
	ErrConflict              = errors.New("resource conflict")
	ErrInvalidInput          = errors.New("invalid input")
	ErrInsufficientStock     = errors.New("insufficient stock")
	ErrProductUnavailable    = errors.New("product unavailable")
	ErrInvalidTransition     = errors.New("invalid order status transition")
	ErrCartEmpty             = errors.New("cart is empty")
	ErrCartLimitExceeded     = errors.New("cart limit exceeded")
	ErrIdempotencyConflict   = errors.New("idempotency key conflict")
	ErrInvalidIdempotencyKey = errors.New("invalid idempotency key")
	ErrStoreCorrupted        = errors.New("store data corrupted")
	ErrArithmeticOverflow    = errors.New("arithmetic overflow")
)

// CodedError pairs a sentinel error with an API error code and a safe client-facing message.
type CodedError struct {
	Sentinel error
	Code     string
	Message  string
}

func (e *CodedError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Sentinel != nil {
		return e.Sentinel.Error()
	}
	return e.Code
}

func (e *CodedError) Unwrap() error {
	return e.Sentinel
}

// NewError constructs a CodedError wrapping sentinel.
func NewError(sentinel error, code, message string) error {
	return &CodedError{
		Sentinel: sentinel,
		Code:     code,
		Message:  message,
	}
}

// Errorf constructs a formatted CodedError wrapping sentinel.
func Errorf(sentinel error, code, format string, args ...any) error {
	return &CodedError{
		Sentinel: sentinel,
		Code:     code,
		Message:  fmt.Sprintf(format, args...),
	}
}

// ErrorCode returns a machine-readable error code for any domain error.
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	switch {
	case errors.Is(err, ErrInsufficientStock):
		return "ERR_INSUFFICIENT_STOCK"
	case errors.Is(err, ErrProductUnavailable):
		return "ERR_PRODUCT_UNAVAILABLE"
	case errors.Is(err, ErrIdempotencyConflict):
		return "ERR_IDEMPOTENCY_CONFLICT"
	case errors.Is(err, ErrInvalidIdempotencyKey):
		return "ERR_INVALID_IDEMPOTENCY_KEY"
	case errors.Is(err, ErrInvalidTransition):
		return "ERR_INVALID_TRANSITION"
	case errors.Is(err, ErrCartEmpty):
		return "ERR_CART_EMPTY"
	case errors.Is(err, ErrCartLimitExceeded):
		return "ERR_CART_LIMIT_EXCEEDED"
	case errors.Is(err, ErrNotFound):
		return "ERR_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return "ERR_CONFLICT"
	case errors.Is(err, ErrArithmeticOverflow):
		return "ERR_ARITHMETIC_OVERFLOW"
	case errors.Is(err, ErrInvalidInput):
		return "ERR_INVALID_INPUT"
	case errors.Is(err, ErrStoreCorrupted):
		return "ERR_STORE_CORRUPTED"
	default:
		return "ERR_INTERNAL"
	}
}

// SafeMessage returns a client-safe message for a domain error without exposing internals.
func SafeMessage(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) && ce.Message != "" {
		return ce.Message
	}
	if err != nil {
		return err.Error()
	}
	return ""
}
