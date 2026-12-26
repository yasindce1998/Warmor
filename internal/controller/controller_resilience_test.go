package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/kube"
)

func TestReconcile_TimesOutStalledResponseBody(t *testing.T) {
	prev := reconcileTimeout
	reconcileTimeout = 100 * time.Millisecond
	t.Cleanup(func() { reconcileTimeout = prev })

	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apis/warmor.io/v1alpha1/warmorpolicies" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
			return
		}
		http.NotFound(w, r)
	}))
	defer blockSrv.Close()

	c := New(kube.New(&kube.Config{BaseURL: blockSrv.URL}), Options{
		ConfigMapNamespace: "default",
		ConfigMapName:      "effective",
	})
	start := time.Now()
	_, err := c.Reconcile(context.Background())
	if err == nil {
		t.Fatal("expected stalled body read to fail under reconcileTimeout")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("reconcile took too long to time out: %v", elapsed)
	}
}

func TestRun_WatchErrorBacksOff(t *testing.T) {
	defaultPolicy := t.TempDir() + "/default.wasm"
	if err := os.WriteFile(defaultPolicy, []byte("default-wasm"), 0o600); err != nil {
		t.Fatal(err)
	}
	var lists, watches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/warmor.io/v1alpha1/warmorpolicies":
			if r.URL.Query().Get("watch") == "true" {
				watches.Add(1)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			lists.Add(1)
			_, _ = w.Write([]byte(`{"metadata":{"resourceVersion":"1"},"items":[]}`))
		case "/api/v1/namespaces/default/configmaps/effective":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"kind":"Status","code":404,"reason":"NotFound"}`))
				return
			}
			_, _ = w.Write([]byte(`{"metadata":{"name":"effective","namespace":"default","resourceVersion":"2"}}`))
		case "/api/v1/namespaces/default/configmaps":
			_, _ = w.Write([]byte(`{"metadata":{"name":"effective","namespace":"default","resourceVersion":"2"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(kube.New(&kube.Config{BaseURL: srv.URL}), Options{
		ConfigMapNamespace: "default",
		ConfigMapName:      "effective",
		DefaultPolicyPath:  defaultPolicy,
		ResyncPeriod:       time.Minute,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_ = c.Run(ctx)

	if got := watches.Load(); got != 1 {
		t.Fatalf("expected watch backoff to limit watch attempts to 1 in 400ms, got %d (lists=%d)", got, lists.Load())
	}
}
