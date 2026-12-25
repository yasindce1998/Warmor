package enforcer

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/yasindce1998/warmor/internal/kernelmap"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

type orderingKernel struct {
	generationKernel
	order []string
}

func (k *orderingKernel) Prepare(id uint64, spec kernelmap.GenerationSpec) error {
	k.order = append(k.order, "prepare")
	return k.generationKernel.Prepare(id, spec)
}

func (k *orderingKernel) Activate(id uint64) error {
	k.order = append(k.order, "activate")
	return k.generationKernel.Activate(id)
}

func (k *orderingKernel) Drain(ctx context.Context) error {
	k.order = append(k.order, "drain")
	return k.generationKernel.Drain(ctx)
}

func (k *orderingKernel) AcknowledgeDrain(id uint64) error {
	k.order = append(k.order, "ack")
	return k.generationKernel.AcknowledgeDrain(id)
}

func TestGenerationDurableCommitContractOrdering(t *testing.T) {
	isolateCacheDir(t)
	e, _ := newTestEnforcer(t, testEnforcerOpts{
		audit: true, policyMap: &fakePolicyMap{}, policyWasm: wasmtest.ConstPolicy(0, &[3]uint32{}),
	})
	k := &orderingKernel{}
	p := &generationTestPlatform{k: &k.generationKernel}
	if err := e.enableGenerations(p); err != nil {
		t.Fatal(err)
	}
	// Replace with ordering spy so startup gen 1 doesn't pollute the trace.
	e.generations.kernel = k
	if err := e.finishGeneration(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })

	k.order = nil
	commit := func() error {
		k.order = append(k.order, "commit")
		return nil
	}
	if err := e.ActivatePolicy(generationCandidate(t, 1), commit); err != nil {
		t.Fatalf("ActivatePolicy failed: %v", err)
	}
	want := []string{"prepare", "activate", "commit", "drain", "ack"}
	if !reflect.DeepEqual(k.order, want) {
		t.Fatalf("activation lifecycle order = %v, want %v", k.order, want)
	}
}

func TestGenerationPendingRejectsPathChangeAndTamperedBytes(t *testing.T) {
	e, k := generationEnforcer(t)
	origPath := generationCandidate(t, 1)
	otherPath := generationCandidate(t, 0)
	origBytes, err := os.ReadFile(origPath)
	if err != nil {
		t.Fatal(err)
	}

	commitCalls := 0
	failCommit := true
	commit := func() error {
		commitCalls++
		if failCommit {
			return errors.New("injected store write failure")
		}
		return nil
	}

	err = e.ActivatePolicy(origPath, commit)
	if !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	var uncertain interface{ ActivationUncertain() bool }
	if !errors.As(err, &uncertain) || !uncertain.ActivationUncertain() {
		t.Fatalf("ErrActivationPending must report ActivationUncertain() == true, got %T", err)
	}
	preparedBefore := len(k.prepared)

	// Switching to a different path while pending must fail without preparing or committing.
	err = e.ActivatePolicy(otherPath, func() error {
		t.Fatal("new path commit hook must not run while another revision is pending")
		return nil
	})
	if !errors.Is(err, ErrActivationPending) || !strings.Contains(err.Error(), origPath) {
		t.Fatalf("expected pending path-mismatch error naming %s, got %v", origPath, err)
	}
	if len(k.prepared) != preparedBefore || commitCalls != 1 {
		t.Fatalf("path change mutated state: prepared=%d->%d commits=%d", preparedBefore, len(k.prepared), commitCalls)
	}

	// Tampering with the pending immutable revision bytes must fail before commit.
	if err := os.WriteFile(origPath, wasmtest.ConstPolicy(0, &[3]uint32{}), 0o600); err != nil {
		t.Fatal(err)
	}
	err = e.ActivatePolicy(origPath, commit)
	if !errors.Is(err, ErrActivationPending) || !strings.Contains(err.Error(), "bytes changed") {
		t.Fatalf("expected tampered-bytes refusal, got %v", err)
	}
	if commitCalls != 1 {
		t.Fatalf("tampered revision invoked durableCommit: calls=%d", commitCalls)
	}

	// Restoring exact original bytes allows retry to resolve cleanly.
	if err := os.WriteFile(origPath, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	failCommit = false
	if err := e.ActivatePolicy(origPath, commit); err != nil {
		t.Fatalf("retry with restored bytes failed: %v", err)
	}
	if commitCalls != 2 || e.generations.pending != nil {
		t.Fatalf("unexpected retry outcome: commitCalls=%d pending=%v", commitCalls, e.generations.pending)
	}
}

func TestGenerationDurableCommitNotRetriedAfterDrainFailure(t *testing.T) {
	e, k := generationEnforcer(t)
	path := generationCandidate(t, 1)
	commitCalls := 0
	commit := func() error {
		commitCalls++
		return nil
	}
	k.drain = func(context.Context) error {
		return errors.New("injected drain failure")
	}

	if err := e.ActivatePolicy(path, commit); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
	}
	if commitCalls != 1 {
		t.Fatalf("commitCalls = %d, want 1", commitCalls)
	}

	// Once durableCommit succeeded, retrying to finish drain must not call it again.
	k.drain = nil
	if err := e.ActivatePolicy(path, commit); err != nil {
		t.Fatalf("drain retry failed: %v", err)
	}
	if commitCalls != 1 {
		t.Fatalf("durableCommit re-invoked after already succeeding: commitCalls=%d", commitCalls)
	}
	if e.generations.pending != nil {
		t.Fatal("pending activation was not cleared after drain retry")
	}
}
