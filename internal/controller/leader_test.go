package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/kube"
)

type fakeLeaseServer struct {
	mu      sync.Mutex
	lease   *leaseObject
	rv      int
	failPut atomic.Bool
	putCode atomic.Int32
	server  *httptest.Server
}

func newFakeLeaseServer(t *testing.T) *fakeLeaseServer {
	t.Helper()
	f := &fakeLeaseServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/coordination.k8s.io/v1/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if f.lease == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 404, "reason": "NotFound", "message": "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(f.lease)
		case http.MethodPost:
			if f.lease != nil {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 409, "reason": "AlreadyExists", "message": "exists"})
				return
			}
			var obj leaseObject
			if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.rv++
			obj.Metadata.ResourceVersion = strconv.Itoa(f.rv)
			f.lease = &obj
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(f.lease)
		case http.MethodPut:
			if f.failPut.Load() {
				code := int(f.putCode.Load())
				if code == 0 {
					code = http.StatusInternalServerError
				}
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "reason": http.StatusText(code), "message": "injected"})
				return
			}
			if f.lease == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var obj leaseObject
			if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if obj.Metadata.ResourceVersion != f.lease.Metadata.ResourceVersion {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 409, "reason": "Conflict", "message": "stale resourceVersion"})
				return
			}
			f.rv++
			obj.Metadata.ResourceVersion = strconv.Itoa(f.rv)
			f.lease = &obj
			_ = json.NewEncoder(w).Encode(f.lease)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeLeaseServer) client() *kube.Client {
	return kube.New(&kube.Config{BaseURL: f.server.URL})
}

func (f *fakeLeaseServer) holder() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lease == nil {
		return ""
	}
	return f.lease.Spec.HolderIdentity
}

func (f *fakeLeaseServer) transitions() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lease == nil {
		return 0
	}
	return f.lease.Spec.LeaseTransitions
}

func TestLeaderElectionConfigValidate(t *testing.T) {
	base := LeaderElectionConfig{
		Namespace:     "warmor",
		Name:          DefaultLeaseName,
		Identity:      "pod-a",
		LeaseDuration: 15 * time.Second,
		RenewDeadline: 10 * time.Second,
		RetryPeriod:   2 * time.Second,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []func(*LeaderElectionConfig){
		func(c *LeaderElectionConfig) { c.Namespace = "" },
		func(c *LeaderElectionConfig) { c.Name = "" },
		func(c *LeaderElectionConfig) { c.Identity = "" },
		func(c *LeaderElectionConfig) { c.LeaseDuration = 0 },
		func(c *LeaderElectionConfig) { c.RenewDeadline = c.LeaseDuration },
		func(c *LeaderElectionConfig) { c.RetryPeriod = c.RenewDeadline },
	}
	for i, mutate := range cases {
		cfg := base
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestLeaderElectionAcquireRenewTakeoverAndRelease(t *testing.T) {
	fake := newFakeLeaseServer(t)
	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	startedA := make(chan struct{})
	doneA := make(chan error, 1)
	go func() {
		doneA <- RunWithLeaderElection(ctxA, fake.client(), LeaderElectionConfig{
			Namespace:     "warmor",
			Name:          DefaultLeaseName,
			Identity:      "pod-a",
			LeaseDuration: 2 * time.Second,
			RenewDeadline: 200 * time.Millisecond,
			RetryPeriod:   40 * time.Millisecond,
			now:           clock,
		}, func(leaderCtx context.Context) error {
			close(startedA)
			<-leaderCtx.Done()
			return leaderCtx.Err()
		})
	}()
	select {
	case <-startedA:
	case <-time.After(2 * time.Second):
		t.Fatal("pod-a did not acquire lease")
	}
	if got := fake.holder(); got != "pod-a" {
		t.Fatalf("holder = %q, want pod-a", got)
	}

	// Competing pod-b stays standby while pod-a holds a fresh lease.
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	startedB := make(chan struct{})
	doneB := make(chan error, 1)
	go func() {
		doneB <- RunWithLeaderElection(ctxB, fake.client(), LeaderElectionConfig{
			Namespace:     "warmor",
			Name:          DefaultLeaseName,
			Identity:      "pod-b",
			LeaseDuration: 2 * time.Second,
			RenewDeadline: 200 * time.Millisecond,
			RetryPeriod:   40 * time.Millisecond,
			now:           clock,
		}, func(leaderCtx context.Context) error {
			close(startedB)
			<-leaderCtx.Done()
			return leaderCtx.Err()
		})
	}()
	select {
	case <-startedB:
		t.Fatal("pod-b acquired lease while pod-a was active")
	case <-time.After(150 * time.Millisecond):
	}

	// Graceful shutdown of pod-a releases the lease so pod-b takes over.
	cancelA()
	if err := <-doneA; err != context.Canceled {
		t.Fatalf("pod-a returned %v, want context.Canceled", err)
	}
	select {
	case <-startedB:
	case <-time.After(2 * time.Second):
		t.Fatal("pod-b did not take over after pod-a released lease")
	}
	if got := fake.holder(); got != "pod-b" {
		t.Fatalf("holder after release = %q, want pod-b", got)
	}

	// Inject a 409 conflict on renew: pod-b must lose leadership immediately.
	fake.putCode.Store(http.StatusConflict)
	fake.failPut.Store(true)
	select {
	case err := <-doneB:
		if err == nil || !strings.Contains(err.Error(), "lost leader lease") {
			t.Fatalf("pod-b conflict error = %v, want lost leader lease", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pod-b did not step down on renew conflict")
	}
	fake.failPut.Store(false)

	// Expired lease held by dead pod-c is taken over by pod-d with transitions incremented.
	advance(10 * time.Second)
	fake.mu.Lock()
	fake.lease.Spec.HolderIdentity = "pod-c"
	fake.lease.Spec.RenewTime = formatMicroTime(clock().Add(-10 * time.Second))
	fake.lease.Spec.LeaseDurationSeconds = 2
	fake.lease.Spec.LeaseTransitions = 1
	fake.mu.Unlock()

	ctxD, cancelD := context.WithCancel(context.Background())
	startedD := make(chan struct{})
	doneD := make(chan error, 1)
	go func() {
		doneD <- RunWithLeaderElection(ctxD, fake.client(), LeaderElectionConfig{
			Namespace:     "warmor",
			Name:          DefaultLeaseName,
			Identity:      "pod-d",
			LeaseDuration: 2 * time.Second,
			RenewDeadline: 200 * time.Millisecond,
			RetryPeriod:   40 * time.Millisecond,
			now:           clock,
		}, func(leaderCtx context.Context) error {
			close(startedD)
			<-leaderCtx.Done()
			return leaderCtx.Err()
		})
	}()
	select {
	case <-startedD:
	case <-time.After(2 * time.Second):
		t.Fatal("pod-d did not take over expired lease")
	}
	if fake.holder() != "pod-d" || fake.transitions() != 2 {
		t.Fatalf("after takeover holder=%q transitions=%d, want pod-d/2", fake.holder(), fake.transitions())
	}
	cancelD()
	<-doneD
}

func TestLeaderElectionStandbyReadinessAndMetric(t *testing.T) {
	ctl := New(nil, Options{})
	h := ctl.Handler()

	// Standby returns 200 on /ready (keeps webhook traffic served) and is_leader=0.
	ctl.SetLeaderState(true, false)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "STANDBY") {
		t.Fatalf("standby /ready = %d %q", rec.Code, rec.Body.String())
	}
	m := httptest.NewRecorder()
	h.ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), "warmor_controller_is_leader 0") {
		t.Fatalf("standby metric missing: %s", m.Body.String())
	}

	// Leader exposes is_leader=1.
	ctl.SetLeaderState(true, true)
	m = httptest.NewRecorder()
	h.ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), "warmor_controller_is_leader 1") {
		t.Fatalf("leader metric missing: %s", m.Body.String())
	}
}

func TestReleaseLeaseConflictRetry(t *testing.T) {
	cfg := LeaderElectionConfig{
		Namespace: "warmor",
		Name:      DefaultLeaseName,
		Identity:  "pod-a",
	}

	t.Run("retries conflict when still holder", func(t *testing.T) {
		fake := newFakeLeaseServer(t)
		fake.mu.Lock()
		fake.rv = 2
		fake.lease = &leaseObject{
			APIVersion: "coordination.k8s.io/v1",
			Kind:       "Lease",
			Metadata:   ObjectMeta{Name: DefaultLeaseName, Namespace: "warmor", ResourceVersion: "2"},
			Spec:       leaseSpec{HolderIdentity: "pod-a", LeaseDurationSeconds: 15},
		}
		fake.mu.Unlock()

		stale := &leaseObject{
			Metadata: ObjectMeta{Name: DefaultLeaseName, Namespace: "warmor", ResourceVersion: "1"},
			Spec:     leaseSpec{HolderIdentity: "pod-a", LeaseDurationSeconds: 15},
		}
		if err := releaseLease(context.Background(), fake.client(), cfg, stale); err != nil {
			t.Fatalf("releaseLease returned error: %v", err)
		}
		if got := fake.holder(); got != "" {
			t.Fatalf("holder = %q, want empty after release retry", got)
		}
	})

	t.Run("does not overwrite new holder on conflict", func(t *testing.T) {
		fake := newFakeLeaseServer(t)
		fake.mu.Lock()
		fake.rv = 2
		fake.lease = &leaseObject{
			APIVersion: "coordination.k8s.io/v1",
			Kind:       "Lease",
			Metadata:   ObjectMeta{Name: DefaultLeaseName, Namespace: "warmor", ResourceVersion: "2"},
			Spec:       leaseSpec{HolderIdentity: "pod-b", LeaseDurationSeconds: 15},
		}
		fake.mu.Unlock()

		stale := &leaseObject{
			Metadata: ObjectMeta{Name: DefaultLeaseName, Namespace: "warmor", ResourceVersion: "1"},
			Spec:     leaseSpec{HolderIdentity: "pod-a", LeaseDurationSeconds: 15},
		}
		if err := releaseLease(context.Background(), fake.client(), cfg, stale); err != nil {
			t.Fatalf("releaseLease returned error: %v", err)
		}
		if got := fake.holder(); got != "pod-b" {
			t.Fatalf("holder = %q, want pod-b preserved", got)
		}
	})

	t.Run("treats deleted lease as already released", func(t *testing.T) {
		fake := newFakeLeaseServer(t)
		stale := &leaseObject{
			Metadata: ObjectMeta{Name: DefaultLeaseName, Namespace: "warmor", ResourceVersion: "1"},
			Spec:     leaseSpec{HolderIdentity: "pod-a", LeaseDurationSeconds: 15},
		}
		if err := releaseLease(context.Background(), fake.client(), cfg, stale); err != nil {
			t.Fatalf("releaseLease returned error on missing lease: %v", err)
		}
	})
}
