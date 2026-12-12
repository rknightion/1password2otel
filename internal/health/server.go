// Package health serves the loopback-only operational /healthz endpoint and
// implements the container exec healthcheck probe.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Server serves GET /healthz on a loopback address.
type Server struct {
	addr    string
	version string
	srv     *http.Server
	ln      net.Listener
}

// Start binds and serves GET /healthz on addr (e.g. "127.0.0.1:8080").
func Start(addr, version string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("health: listen %s: %w", addr, err)
	}
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": v,
		})
	})

	hs := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	s := &Server{
		addr:    ln.Addr().String(),
		version: v,
		srv:     hs,
		ln:      ln,
	}
	go func() {
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return s, nil
}

// Addr returns the bound TCP address (useful when listening on port 0 in tests).
func (s *Server) Addr() string {
	return s.addr
}

// Shutdown gracefully stops the HTTP listener.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

// Probe performs an HTTP GET against http://<listenAddr>/healthz for container
// healthchecks (5-second timeout).
func Probe(ctx context.Context, listenAddr string) error {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return errors.New("healthcheck: admin.listen is disabled")
	}
	target := "http://" + addr + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: build request: %w", err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: request %s: %w", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s returned HTTP %d", target, resp.StatusCode)
	}
	return nil
}
