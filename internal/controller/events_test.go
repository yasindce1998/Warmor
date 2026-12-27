package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/kube"
)

func TestEmitStatusEventsOnTransitions(t *testing.T) {
	var mu sync.Mutex
	var events []kubeEvent
	var failStatus int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/status"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/events"):
			if failStatus != 0 {
				w.WriteHeader(failStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": failStatus, "message": "denied"})
				return
			}
			var ev kubeEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctl := New(kube.New(&kube.Config{BaseURL: srv.URL}), Options{EmitEvents: true})
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	ctl.now = func() time.Time { return now }

	cr := &WarmorPolicy{
		Metadata: ObjectMeta{Namespace: "app", Name: "deny-tmp", UID: "uid-1", ResourceVersion: "10"},
	}
	published := &WarmorPolicyStatus{
		Phase:              PhasePublished,
		ObservedGeneration: 1,
		Conditions: []PolicyCondition{
			{Type: "Published", Status: "True", Reason: "Published", Message: "accepted source is published"},
		},
	}
	if err := ctl.updateStatus(context.Background(), cr, published); err != nil {
		t.Fatalf("updateStatus published: %v", err)
	}
	// Identical status must not emit a duplicate event.
	cr.Status = published
	if err := ctl.updateStatus(context.Background(), cr, &WarmorPolicyStatus{
		Phase:              PhasePublished,
		ObservedGeneration: 1,
		Conditions:         append([]PolicyCondition(nil), published.Conditions...),
	}); err != nil {
		t.Fatalf("updateStatus unchanged: %v", err)
	}

	// SelectorPending emits a Warning event.
	pending := &WarmorPolicyStatus{
		Phase:              PhasePending,
		ObservedGeneration: 2,
		Conditions: []PolicyCondition{
			{Type: "Validated", Status: "False", Reason: "SelectorNotSupported", Message: "workload-scoped execution is not implemented"},
		},
	}
	now = now.Add(time.Second)
	if err := ctl.updateStatus(context.Background(), cr, pending); err != nil {
		t.Fatalf("updateStatus pending: %v", err)
	}

	// Event emission errors (e.g. 403 RBAC) must never fail status reconciliation.
	failStatus = http.StatusForbidden
	cr.Status = pending
	errored := &WarmorPolicyStatus{
		Phase:              PhaseError,
		ObservedGeneration: 3,
		Conditions: []PolicyCondition{
			{Type: "Validated", Status: "False", Reason: "InvalidPolicy", Message: "desired spec failed policy validation"},
		},
	}
	now = now.Add(time.Second)
	if err := ctl.updateStatus(context.Background(), cr, errored); err != nil {
		t.Fatalf("updateStatus should succeed even when event POST returns 403: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(events), events)
	}
	if events[0].Type != "Normal" || events[0].Reason != "Published" || events[0].InvolvedObject.UID != "uid-1" || events[0].Source.Component != "warmor-controller" {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[1].Type != "Warning" || events[1].Reason != "SelectorNotSupported" || events[1].InvolvedObject.Namespace != "app" {
		t.Fatalf("unexpected second event: %+v", events[1])
	}
}
