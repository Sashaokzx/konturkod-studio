package httpapi

import (
	"log/slog"
	"net/http"
	"sync"
	"time"

	"roastcraft/internal/auth"
)

const maxAuditEvents = 80

// AuditEvent is a sanitized security/admin audit record displayed in the admin dashboard.
type AuditEvent struct {
	At      time.Time `json:"at"`
	Event   string    `json:"event"`
	Level   string    `json:"level"` // "info", "warn", "danger"
	Actor   string    `json:"actor"`
	IP      string    `json:"ip"`
	Details string    `json:"details"`
}

// AuditLog maintains an in-memory bounded ring of recent security events alongside slog output.
type AuditLog struct {
	mu     sync.RWMutex
	events []AuditEvent
	logger *slog.Logger
}

func NewAuditLog(logger *slog.Logger) *AuditLog {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditLog{
		events: make([]AuditEvent, 0, maxAuditEvents),
		logger: logger,
	}
}

func (a *AuditLog) Record(r *http.Request, level, event, actor, details string) {
	if a == nil {
		return
	}
	ip := auth.ClientIP(r)
	if actor == "" {
		actor = "anonymous"
	}
	ev := AuditEvent{
		At:      time.Now().UTC(),
		Event:   event,
		Level:   level,
		Actor:   actor,
		IP:      ip,
		Details: details,
	}

	a.mu.Lock()
	a.events = append([]AuditEvent{ev}, a.events...)
	if len(a.events) > maxAuditEvents {
		a.events = a.events[:maxAuditEvents]
	}
	a.mu.Unlock()

	attrs := []any{
		slog.String("security_event", event),
		slog.String("actor", actor),
		slog.String("ip", ip),
		slog.String("details", details),
	}
	if r != nil {
		attrs = append(attrs, slog.String("method", r.Method), slog.String("path", r.URL.Path))
	}
	switch level {
	case "danger":
		a.logger.Warn("security audit alert", attrs...)
	case "warn":
		a.logger.Warn("security audit warning", attrs...)
	default:
		a.logger.Info("security audit", attrs...)
	}
}

func (a *AuditLog) Recent(limit int) []AuditEvent {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := len(a.events)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]AuditEvent, n)
	copy(out, a.events[:n])
	return out
}
