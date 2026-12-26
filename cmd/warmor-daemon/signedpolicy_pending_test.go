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
}
