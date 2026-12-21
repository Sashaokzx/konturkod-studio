package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"roastcraft/internal/auth"
	"roastcraft/internal/config"
	"roastcraft/internal/httpapi"
	"roastcraft/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	st, err := store.Open(cfg.DataFile)
	if err != nil {
		logger.Error("failed to open store", slog.String("error", err.Error()))
		os.Exit(1)
	}

	authSvc, err := auth.NewService(cfg)
	if err != nil {
		logger.Error("failed to initialize auth service", slog.String("error", err.Error()))
		os.Exit(1)
	}

	if cfg.Env == config.EnvDevelopment {
		if cfg.DevGeneratedAdminPassword != "" {
			_, _ = fmt.Fprintf(os.Stderr, "[KONTURKOD DEV] Generated one-time admin password for user %q: %s\n", cfg.AdminUser, cfg.DevGeneratedAdminPassword)
		}
		_, _ = fmt.Fprintf(os.Stderr, "[KONTURKOD DEV] Hidden admin panel URL: http://%s%s/login\n", cfg.Addr, cfg.AdminPath)
	}

	handler, err := httpapi.NewServer(cfg, st, authSvc, logger)
	if err != nil {
		logger.Error("failed to initialize http server", slog.String("error", err.Error()))
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("КонтурКод server starting", slog.Any("config", cfg))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case srvErr := <-errCh:
		if srvErr != nil {
			logger.Error("http server terminated with error", slog.String("error", srvErr.Error()))
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown error", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("RoastCraft Supply server stopped cleanly")
	}
}
