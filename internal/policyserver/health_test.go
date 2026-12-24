package policyserver

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealthMuxReadinessTransitions(t *testing.T) {
	s := NewServer(ServerConfig{Insecure: true})
	h := s.healthMux()

	get := func(method, path string) int {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if got := get(http.MethodGet, "/health"); got != http.StatusOK {
		t.Fatalf("/health before start = %d, want 200", got)
	}
	if got := get(http.MethodGet, "/ready"); got != http.StatusServiceUnavailable {
		t.Fatalf("/ready before start = %d, want 503", got)
	}
	s.ready.Store(true)
	if got := get(http.MethodGet, "/ready"); got != http.StatusOK {
		t.Fatalf("/ready after start = %d, want 200", got)
	}
	if got := get(http.MethodHead, "/ready"); got != http.StatusOK {
		t.Fatalf("HEAD /ready = %d, want 200", got)
	}
	if got := get(http.MethodPost, "/health"); got != http.StatusMethodNotAllowed {
		t.Fatalf("POST /health = %d, want 405", got)
	}
	if got := get(http.MethodGet, "/unknown"); got != http.StatusNotFound {
		t.Fatalf("GET /unknown = %d, want 404", got)
	}
}

func TestHealthListenerStartAndShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	healthAddr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	s := NewServer(ServerConfig{Addr: "127.0.0.1:0", Insecure: true, HealthAddr: healthAddr})
	startErr := make(chan error, 1)
	go func() { startErr <- s.Start() }()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("http://" + healthAddr + "/ready")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("health listener did not become ready (last error: %v)", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-startErr:
		if err != nil {
			t.Fatalf("Start returned: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after Shutdown")
	}
	if s.ready.Load() {
		t.Fatal("ready still set after Shutdown")
	}
}
