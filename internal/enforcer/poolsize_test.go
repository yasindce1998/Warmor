package enforcer

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/yasindce1998/warmor/internal/policyhost"
)

func TestEffectiveWASMPoolSize(t *testing.T) {
	if got := effectiveWASMPoolSize(0); got != runtime.NumCPU() {
		t.Fatalf("effectiveWASMPoolSize(0) = %d, want runtime.NumCPU() (%d)", got, runtime.NumCPU())
	}
	if got := effectiveWASMPoolSize(-3); got != runtime.NumCPU() {
		t.Fatalf("effectiveWASMPoolSize(-3) = %d, want runtime.NumCPU() (%d)", got, runtime.NumCPU())
	}
	if got := effectiveWASMPoolSize(1); got != 1 {
		t.Fatalf("effectiveWASMPoolSize(1) = %d, want 1", got)
	}
	if got := effectiveWASMPoolSize(3); got != 3 {
		t.Fatalf("effectiveWASMPoolSize(3) = %d, want 3", got)
	}
}

func TestNewEnforcerRejectsInvalidWASMPoolSize(t *testing.T) {
	_, err := New(context.Background(), "unused.wasm", &Options{WASMPoolSize: -1})
	if err == nil || !strings.Contains(err.Error(), "invalid WASMPoolSize") {
		t.Fatalf("expected invalid WASMPoolSize error, got %v", err)
	}

	_, err = New(context.Background(), "unused.wasm", &Options{
		WASMPoolSize:      1,
		SupervisedBackend: &policyhost.Config{},
	})
	if err == nil || !strings.Contains(err.Error(), "supervised backend") {
		t.Fatalf("expected supervised backend incompatibility error, got %v", err)
	}
}
