//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/policyserver"
)

func signedAssignmentFromBundle(d assignment.Deployment, b assignment.Bundle) *policyserver.PolicyAssignment {
	return &policyserver.PolicyAssignment{
		PolicyID:           d.Policy.ID,
		Version:            int64(d.Policy.Version),
		WASMHash:           assignment.Digest(b.WASM),
		Envelope:           b.Envelope,
		Signature:          b.ArtifactSignature,
		DeploymentSequence: d.Sequence,
	}
}

func TestSignedPolicyUpdate_RetainsPendingAndCleansPreCommitFailure(t *testing.T) {
	f := newSignedFixture(t)
	d := f.base
	b := f.bundle(t, d, 0)
	a := signedAssignmentFromBundle(d, b)

	// 1. Pre-commit failure (not ErrActivationPending, not ErrIndeterminate) cleans up staged dir.
	var failedPath string
	err := f.m.update(a, b.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		failedPath = path
		return errors.New("pre-commit rejection")
	})
	if err == nil || failedPath == "" {
		t.Fatalf("expected pre-commit rejection after staging, got failedPath=%q err=%v", failedPath, err)
	}
	if _, statErr := os.Stat(filepath.Dir(failedPath)); !os.IsNotExist(statErr) {
		t.Fatalf("expected pre-commit failed revision dir to be removed, got err=%v", statErr)
	}

	// 2. ErrActivationPending must retain the staged revision dir so a live generation can retry it.
	var pendingPath string
	err = f.m.update(a, b.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		pendingPath = path
		return errors.Join(enforcer.ErrActivationPending, errors.New("injected post-activate commit failure"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) || pendingPath == "" {
		t.Fatalf("expected ErrActivationPending after staging, got pendingPath=%q err=%v", pendingPath, err)
	}
	if _, statErr := os.Stat(pendingPath); statErr != nil {
		t.Fatalf("pending revision module removed out from under live generation: %v", statErr)
	}
	if f.m.pending == nil || f.m.pending.modulePath != pendingPath {
		t.Fatalf("expected m.pending to track %q, got %+v", pendingPath, f.m.pending)
	}
}

func TestSignedPolicyUpdate_RetriesPendingBeforeNewAssignment(t *testing.T) {
	f := newSignedFixture(t)
	d1 := f.base
	b1 := f.bundle(t, d1, 0)
	a1 := signedAssignmentFromBundle(d1, b1)

	d2 := f.base
	d2.Policy.Version = 2
	d2.Sequence = 2
	b2 := f.bundle(t, d2, 1)
	a2 := signedAssignmentFromBundle(d2, b2)

	// Stage d1 and leave it pending (activate returns ErrActivationPending before commit succeeds).
	var pendingPath string
	err := f.m.update(a1, b1.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		pendingPath = path
		return errors.Join(enforcer.ErrActivationPending, errors.New("injected post-activate commit failure"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) || pendingPath == "" {
		t.Fatalf("expected ErrActivationPending, got path=%q err=%v", pendingPath, err)
	}

	// Submitting d2 while d1 is still failing retry must NOT stage d2.
	var seen []string
	err = f.m.update(a2, b2.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		seen = append(seen, path)
		return errors.Join(enforcer.ErrActivationPending, errors.New("still pending"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) {
		t.Fatalf("expected retry ErrActivationPending, got %v", err)
	}
	if len(seen) != 1 || seen[0] != pendingPath {
		t.Fatalf("expected only pending path %q to be retried, got %v", pendingPath, seen)
	}

	// Once d1 retry commits cleanly, d2 proceeds and activates with a distinct staged dir.
	seen = nil
	err = f.m.update(a2, b2.WASM, func(path string, _ assignment.Policy, commit func() error) error {
		seen = append(seen, path)
		return commit()
	})
	if err != nil {
		t.Fatalf("expected recovery of d1 and activation of d2, got %v", err)
	}
	if len(seen) != 2 || seen[0] != pendingPath || seen[1] == pendingPath {
		t.Fatalf("expected [pendingPath, newPath], got %v", seen)
	}
	if f.m.pending != nil {
		t.Fatalf("expected m.pending cleared after recovery + new activation, got %+v", f.m.pending)
	}
	if _, statErr := os.Stat(pendingPath); statErr != nil {
		t.Fatalf("published revision %q should stay retained: %v", pendingPath, statErr)
	}

	// Retrying the same pending assignment resolves it without staging a duplicate dir.
	d3 := f.base
	d3.Policy.Version = 3
	d3.Sequence = 3
	b3 := f.bundle(t, d3, 0)
	a3 := signedAssignmentFromBundle(d3, b3)
	var p3 string
	err = f.m.update(a3, b3.WASM, func(path string, _ assignment.Policy, _ func() error) error {
		p3 = path
		return enforcer.ErrActivationPending
	})
	if !errors.Is(err, enforcer.ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending for d3, got %v", err)
	}
	seen = nil
	err = f.m.update(a3, b3.WASM, func(path string, _ assignment.Policy, commit func() error) error {
		seen = append(seen, path)
		return commit()
	})
	if err != nil {
		t.Fatalf("same-assignment retry failed: %v", err)
	}
	if len(seen) != 1 || seen[0] != p3 {
		t.Fatalf("expected same-assignment retry to reuse %q, got %v", p3, seen)
	}
	if f.m.pending != nil {
		t.Fatalf("expected m.pending cleared after same-assignment retry")
	}
}

func TestSignedPolicyUpdate_DrainPendingAfterDurableCommitIsRetryable(t *testing.T) {
	f := newSignedFixture(t)
	d := f.base
	b := f.bundle(t, d, 0)
	a := signedAssignmentFromBundle(d, b)

	// Simulate atomic generation: commit() writes agentstore durably, then drain returns ErrActivationPending.
	commitCalls := 0
	var committedHook func() error
	err := f.m.update(a, b.WASM, func(_ string, _ assignment.Policy, commit func() error) error {
		committedHook = commit
		commitCalls++
		if cErr := commit(); cErr != nil {
			return cErr
		}
		return errors.Join(enforcer.ErrActivationPending, errors.New("drain timeout"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	if f.m.fatal != nil {
		t.Fatalf("drain-pending after durable commit must not latch fatal: %v", f.m.fatal)
	}
	if f.m.pending == nil || !f.m.pending.committed {
		t.Fatalf("expected pending committed revision retained, got %+v", f.m.pending)
	}

	// Retry finishes drain without re-invoking the durable store commit.
	reused := false
	err = f.m.update(a, b.WASM, func(_ string, _ assignment.Policy, commit func() error) error {
		reused = commit != nil && committedHook != nil
		return nil
	})
	if err != nil {
		t.Fatalf("expected drain retry to succeed, got %v", err)
	}
	if !reused || commitCalls != 1 || f.m.pending != nil || f.m.fatal != nil {
		t.Fatalf("unexpected recovery state: reused=%v commitCalls=%d pending=%v fatal=%v", reused, commitCalls, f.m.pending, f.m.fatal)
	}

	// Non-pending failure after durable commit must still latch m.fatal fail-closed.
	d2 := f.base
	d2.Policy.Version = 2
	d2.Sequence = 2
	b2 := f.bundle(t, d2, 1)
	a2 := signedAssignmentFromBundle(d2, b2)
	err = f.m.update(a2, b2.WASM, func(_ string, _ assignment.Policy, commit func() error) error {
		if cErr := commit(); cErr != nil {
			return cErr
		}
		return errors.New("userspace swap failure")
	})
	if err == nil || f.m.fatal == nil {
		t.Fatalf("expected non-pending failure after durable commit to latch fatal, got err=%v fatal=%v", err, f.m.fatal)
	}
}
