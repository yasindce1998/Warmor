package enforcer

import (
	"errors"
	"testing"

	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

func TestActivateGenerationCandidate_RejectsBeforePrepareWithoutFault(t *testing.T) {
	isolateCacheDir(t)
	e, _ := newTestEnforcer(t, testEnforcerOpts{
		audit: true, policyMap: &fakePolicyMap{}, policyWasm: wasmtest.ConstPolicy(0, &[3]uint32{}),
	})
	k := &orderingKernel{}
	e.generations = &generationDispatch{
		states:  map[uint64]*evaluationGeneration{1: {id: 1, evaluator: e.evaluator, backend: e.ownedBackend(), cache: e.cache, policyID: e.policyID}},
		current: 1,
		next:    1,
		kernel:  k,
	}
	e.policyGen.Store(1)

	badBytes := wasmtest.ConstPolicy(1, &[3]uint32{})
	swapped := false
	err := e.activateGenerationCandidate(generationCandidateSpec{
		path: controllerPolicyName,
		data: badBytes,
		check: func(Evaluator) error {
			return errors.New("metadata mismatch")
		},
		onSwap: func() { swapped = true },
	}, nil, nil)
	if err == nil || err.Error() != "metadata mismatch" {
		t.Fatalf("expected metadata mismatch, got %v", err)
	}
	if len(k.order) != 0 {
		t.Fatalf("rejected candidate must not touch kernel map, got ops %v", k.order)
	}
	if swapped {
		t.Fatal("onSwap must not run for rejected candidate")
	}
	if e.controllerFault.Load() {
		t.Fatal("rejected generation candidate must not latch controllerFault")
	}
	if e.generations.current != 1 {
		t.Fatalf("live generation changed on rejection: %d", e.generations.current)
	}
}

func TestActivateGenerationCandidate_InMemorySwapAndPendingDigestCheck(t *testing.T) {
	isolateCacheDir(t)
	e, _ := newTestEnforcer(t, testEnforcerOpts{
		audit: true, policyMap: &fakePolicyMap{}, policyWasm: wasmtest.ConstPolicy(0, &[3]uint32{}),
	})
	k := &orderingKernel{}
	e.generations = &generationDispatch{
		states:  map[uint64]*evaluationGeneration{1: {id: 1, evaluator: e.evaluator, backend: e.ownedBackend(), cache: e.cache, policyID: e.policyID}},
		current: 1,
		next:    1,
		kernel:  k,
	}
	e.policyGen.Store(1)

	candBytes := wasmtest.ConstPolicy(1, &[3]uint32{})
	otherBytes := wasmtest.ConstPolicy(0, &[3]uint32{})
	commitCalls := 0
	failCommit := true
	swapped := false
	manifest := nodereceipt.Manifest{SignedPublicationID: "pub-2"}
	commit := func() error {
		commitCalls++
		if failCommit {
			return errors.New("transient commit failure")
		}
		return nil
	}
	cand := generationCandidateSpec{
		path:   controllerPolicyName,
		data:   candBytes,
		onSwap: func() { swapped = true; e.setControllerActivation(manifest) },
	}
	// First attempt activates gen 2, runs onSwap, then fails commit -> ErrActivationPending.
	err := e.activateGenerationCandidate(cand, commit, nil)
	if !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	if !swapped || e.controllerPolicy.SignedPublicationID != "pub-2" || e.activation.SignedPublicationID != "pub-2" {
		t.Fatalf("expected onSwap to publish manifest, got swapped=%v manifest=%+v act=%+v", swapped, e.controllerPolicy, e.activation)
	}
	if e.controllerFault.Load() {
		t.Fatal("pending generation commit must not latch controllerFault")
	}

	// Retrying with different in-memory bytes must fail closed without re-invoking commit.
	err = e.activateGenerationCandidate(generationCandidateSpec{path: controllerPolicyName, data: otherBytes}, commit, nil)
	if !errors.Is(err, ErrActivationPending) || commitCalls != 1 {
		t.Fatalf("expected digest mismatch refusal without commit retry, got err=%v commitCalls=%d", err, commitCalls)
	}

	// Retrying with the exact original bytes finishes commit and clears pending.
	failCommit = false
	err = e.activateGenerationCandidate(cand, commit, nil)
	if err != nil {
		t.Fatalf("expected pending retry to succeed, got %v", err)
	}
	if commitCalls != 2 || e.generations.pending != nil || e.generations.current != 2 {
		t.Fatalf("unexpected post-retry state: commitCalls=%d pending=%v current=%d", commitCalls, e.generations.pending, e.generations.current)
	}
}

func TestActivateGenerationCandidate_StartupPendingDrainsThenActivates(t *testing.T) {
	isolateCacheDir(t)
	e, _ := newTestEnforcer(t, testEnforcerOpts{
		audit: true, policyMap: &fakePolicyMap{}, policyWasm: wasmtest.ConstPolicy(0, &[3]uint32{}),
	})
	k := &orderingKernel{}
	oldGen := &evaluationGeneration{id: 0, evaluator: e.evaluator, backend: e.ownedBackend(), cache: e.cache, policyID: e.policyID}
	curGen := &evaluationGeneration{id: 1, evaluator: e.evaluator, backend: e.ownedBackend(), cache: e.cache, policyID: e.policyID}
	e.generations = &generationDispatch{
		states:  map[uint64]*evaluationGeneration{0: oldGen, 1: curGen},
		current: 1,
		next:    1,
		kernel:  k,
		pending: &generationActivation{durable: true, old: oldGen},
	}
	e.policyGen.Store(1)

	candBytes := wasmtest.ConstPolicy(1, &[3]uint32{})
	swapped := false
	commitCalled := false
	err := e.activateGenerationCandidate(generationCandidateSpec{
		path:   controllerPolicyName,
		data:   candBytes,
		onSwap: func() { swapped = true },
	}, func() error {
		commitCalled = true
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("expected startup pending drain + candidate activation to succeed, got %v", err)
	}
	if !swapped || !commitCalled || e.generations.current != 2 || e.generations.pending != nil {
		t.Fatalf("startup pending did not fall through to activate candidate: swapped=%v commit=%v current=%d pending=%v",
			swapped, commitCalled, e.generations.current, e.generations.pending)
	}
}
