package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tracker.local/backend/internal/tracker"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server stopped", "error", err.Error())
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	s, err := tracker.Open(ctx, env("MONGO_URI", "mongodb://127.0.0.1:27128"), env("MONGO_DATABASE", "tracker"))
	cancel()
	if err != nil {
		return errors.New("cannot connect to MongoDB or create required indexes")
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Client.Disconnect(ctx)
	}()
	google, err := tracker.NewGoogleAuth(context.Background(), os.Getenv("GOOGLE_CLIENT_ID"))
	if err != nil {
		return err
	}
	handler := tracker.NewAPI(s, google)
	if value := os.Getenv("TRUSTED_PROXY_IP"); value != "" {
		proxy, err := netip.ParseAddr(value)
		if err != nil {
			return errors.New("invalid TRUSTED_PROXY_IP")
		}
		handler = tracker.ProxyClientIP(handler, proxy)
	}
	server := &http.Server{Addr: env("HTTP_ADDR", "127.0.0.1:18088"), Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	stopping, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { slog.Info("tracker API listening", "address", server.Addr); done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-stopping.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
}
