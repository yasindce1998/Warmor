//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/enforcer"
)

// Phase 3.1 preparation harness: composes signedPolicyManager.update, real
// agentstore.Store, real policyRevisionStager directories, and an
// atomic-generation-shaped activate callback while confirming the production
// refusal guard remains intact.
func TestSignedPolicyGenerationHarness_LifecycleAndReplayMonotonicity(t *testing.T) {
	if err := checkSignedBackendCombination(true, true, false); err == nil {
		t.Fatal("production signed+atomic refusal guard must remain intact")
	}

	f := newSignedFixture(t)
	d1 := f.base
	b1 := f.bundle(t, d1, 0)
	a1 := signedAssignmentFromBundle(d1, b1)

	d2 := f.base
	d2.Policy.Version = 2
	d2.Sequence = 2
	b2 := f.bundle(t, d2, 1)
	a2 := signedAssignmentFromBundle(d2, b2)

	d3 := f.base
	d3.Policy.Version = 3
	d3.Sequence = 3
	b3 := f.bundle(t, d3, 0)
	a3 := signedAssignmentFromBundle(d3, b3)

	// 1. Pre-pointer-flip failure cleans up staged dir and leaves HighWater at 0.
	var preFlipPath string
	err := f.m.update(a1, b1.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		preFlipPath = path
		return errors.New("prepare failed before pointer flip")
	})
	if err == nil || preFlipPath == "" || f.m.pending != nil {
		t.Fatalf("unexpected pre-flip result: err=%v path=%q pending=%+v", err, preFlipPath, f.m.pending)
	}
	if _, statErr := os.Stat(filepath.Dir(preFlipPath)); !os.IsNotExist(statErr) {
		t.Fatalf("pre-flip staged dir not cleaned: %v", statErr)
	}
	if snap, sErr := f.m.store.Snapshot(); sErr != nil || snap.HighWater != 0 {
		t.Fatalf("pre-flip failure bumped HighWater: %+v %v", snap, sErr)
	}

	// 2. Post-pointer-flip store failure (clock expires after verify/prepare,
	// before durable store commit) retains staged dir, leaves durable store at
	// HighWater 0, and blocks d2 from staging.
	savedNow := f.m.now
	var pending1 string
	err = f.m.update(a1, b1.WASM, func(path string, _ assignment.Policy, commit func() error) error {
		pending1 = path
		f.m.now = func() time.Time { return f.clock.Add(2 * time.Minute) }
		if cErr := commit(); cErr != nil {
			return errors.Join(enforcer.ErrActivationPending, cErr)
		}
		return nil
	})
	if !errors.Is(err, enforcer.ErrActivationPending) || !errors.Is(err, assignment.ErrClock) {
		t.Fatalf("expected ErrActivationPending+ErrClock, got %v", err)
	}
	if _, statErr := os.Stat(pending1); statErr != nil {
		t.Fatalf("pending revision dir missing: %v", statErr)
	}
	if snap, sErr := f.m.store.Snapshot(); sErr != nil || snap.HighWater != 0 || snap.Active != nil {
		t.Fatalf("failed store commit mutated durable store: %+v %v", snap, sErr)
	}
	// Simulated restart check on durable state file.
	if err := f.m.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := agentstore.Open(filepath.Join(f.m.root, "assignment.json"), f.m.target)
	if err != nil {
		t.Fatal(err)
	}
	f.m.store = reopened
	f.m.commit = reopened.Commit
	if snap, sErr := reopened.Snapshot(); sErr != nil || snap.HighWater != 0 || snap.Active != nil {
		t.Fatalf("reopened store saw unpublished revision: %+v %v", snap, sErr)
	}

	// Refresh clock; submitting d2 resolves pending d1 first, then commits d2 in a new dir.
	f.m.now = savedNow
	var seen []string
	err = f.m.update(a2, b2.WASM, func(path string, _ assignment.Policy, commit func() error) error {
		seen = append(seen, path)
		return commit()
	})
	if err != nil {
		t.Fatalf("recovery of d1 + activation of d2 failed: %v", err)
	}
	if len(seen) != 2 || seen[0] != pending1 || seen[1] == pending1 {
		t.Fatalf("expected [pending1, newDir], got %v", seen)
	}
	if snap, sErr := f.m.store.Snapshot(); sErr != nil || snap.HighWater != 2 {
		t.Fatalf("expected HighWater 2, got %+v %v", snap, sErr)
	}

	// 3. Drain failure after durable store commit for d3 stays retryable even if
	// the clock expires before drain retry (durable commit is NOT re-invoked).
	durableDone := false
	err = f.m.update(a3, b3.WASM, func(_ string, _ assignment.Policy, commit func() error) error {
		if !durableDone {
			if cErr := commit(); cErr != nil {
				return cErr
			}
			durableDone = true
		}
		return errors.Join(enforcer.ErrActivationPending, errors.New("drain timeout"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) || !durableDone || f.m.fatal != nil {
		t.Fatalf("expected retryable drain pending after durable commit: err=%v durable=%v fatal=%v", err, durableDone, f.m.fatal)
	}
	// While clock health is expired, m.update fails closed without latching fatal or dropping m.pending.
	f.m.now = func() time.Time { return f.clock.Add(2 * time.Minute) }
	err = f.m.update(a3, b3.WASM, func(_ string, _ assignment.Policy, _ func() error) error {
		t.Fatal("expired clock must not enter activate")
		return nil
	})
	if !errors.Is(err, assignment.ErrClock) || f.m.pending == nil || f.m.fatal != nil {
		t.Fatalf("expected fail-closed ErrClock retaining pending: err=%v pending=%+v fatal=%v", err, f.m.pending, f.m.fatal)
	}
	// After clock refresh, retry finishes drain without re-invoking commit (no ErrReplay).
	f.m.now = savedNow
	err = f.m.update(a3, b3.WASM, func(_ string, _ assignment.Policy, _ func() error) error {
		return nil
	})
	if err != nil || f.m.pending != nil || f.m.fatal != nil {
		t.Fatalf("drain retry after clock refresh failed: err=%v pending=%+v fatal=%v", err, f.m.pending, f.m.fatal)
	}
	if snap, sErr := f.m.store.Snapshot(); sErr != nil || snap.HighWater != 3 {
		t.Fatalf("expected HighWater 3 after drain retry, got %+v %v", snap, sErr)
	}
	// Replaying d3 is rejected with ErrReplay.
	v3, err := f.m.verify(b3)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.m.store.Commit(v3, filepath.Base(filepath.Dir(seen[1])), assignment.Clock{Now: f.clock, Trusted: true}); !errors.Is(err, agentstore.ErrReplay) {
		t.Fatalf("expected ErrReplay for d3, got %v", err)
	}
}
