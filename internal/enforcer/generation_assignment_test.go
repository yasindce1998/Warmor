//go:build linux

package enforcer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

type genAssignmentFixture struct {
	root      string
	statePath string
	target    assignment.Target
	store     *agentstore.Store
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	trust     assignment.Trust
	clock     assignment.Clock
	opts      assignment.VerifyOptions
}

func newGenAssignmentFixture(t *testing.T) *genAssignmentFixture {
	t.Helper()
	root := t.TempDir()
	statePath := filepath.Join(root, "assignment.json")
	target := assignment.Target{Scope: "test-scope", Audience: "gen-agent"}
	store, err := agentstore.Create(statePath, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := assignment.Clock{Now: time.Unix(1800000001, 0), Trusted: true}
	return &genAssignmentFixture{
		root:      root,
		statePath: statePath,
		target:    target,
		store:     store,
		pub:       pub,
		priv:      priv,
		trust:     assignment.Trust{"test": assignment.Key{Public: pub, Target: target}},
		clock:     clock,
		opts: assignment.VerifyOptions{
			Target:           target,
			Clock:            clock,
			SupportedABIs:    []uint32{1},
			AllowedCompilers: []string{"wasmtest"},
			MaxLifetime:      time.Hour,
		},
	}
}

func (f *genAssignmentFixture) stage(t *testing.T, revision string, module []byte) string {
	t.Helper()
	dir := filepath.Join(f.root, revision)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "module.wasm")
	if err := os.WriteFile(path, module, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f *genAssignmentFixture) verify(t *testing.T, seq uint64, version uint64, module []byte) assignment.Verified {
	t.Helper()
	d := assignment.Deployment{
		Format: assignment.Format,
		KeyID:  "test",
		Target: f.target,
		Policy: assignment.Policy{
			ID:       "policy",
			Version:  version,
			ABI:      1,
			Compiler: "wasmtest",
			SHA256:   assignment.Digest(module),
			Posture:  assignment.Posture{Mode: "audit", DefaultAction: "allow"},
		},
		Sequence:  seq,
		IssuedAt:  1800000000,
		ExpiresAt: 1800003600,
	}
	env, err := assignment.Sign(f.priv, d)
	if err != nil {
		t.Fatal(err)
	}
	v, err := assignment.Verify(env, module, f.trust, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f *genAssignmentFixture) reopenSnapshot(t *testing.T) agentstore.State {
	t.Helper()
	// Store holds an exclusive flock, so close and reopen cleanly to simulate restart.
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := agentstore.Open(f.statePath, f.target)
	if err != nil {
		t.Fatal(err)
	}
	f.store = st
	snap, err := st.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// Phase 3.1 preparation harness: exercises a real agentstore.Store against the
// Enforcer's atomic-generation lifecycle (activateGenerationCandidate) without
// lifting errSignedAssignmentGenerationsStartup/Activate.
func TestGenerationAssignment_PrePointerFlipFailurePreservesOldAndHighWater(t *testing.T) {
	e, k := generationEnforcer(t)
	f := newGenAssignmentFixture(t)
	mod := wasmtest.ConstPolicy(1, &[3]uint32{})
	badPath := f.stage(t, "revision-bad", []byte("not-wasm"))
	goodPath := f.stage(t, "revision-1", mod)
	v := f.verify(t, 1, 1, mod)

	commitCalls := 0
	commit := func() error {
		commitCalls++
		return f.store.Commit(v, "revision-1", f.clock)
	}

	// Invalid WASM rejected before Prepare; HighWater untouched, gen 1 stays live.
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: badPath}, commit, nil); err == nil {
		t.Fatal("invalid WASM candidate accepted")
	}
	if e.generations.current != 1 || commitCalls != 0 {
		t.Fatalf("invalid candidate mutated state: current=%d commits=%d", e.generations.current, commitCalls)
	}

	// Prepare failure leaves old gen live and never consumes authorization.
	k.prepareErr = errors.New("injected prepare failure")
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: goodPath}, commit, nil); err == nil {
		t.Fatal("prepare failure succeeded")
	}
	k.prepareErr = nil
	if e.generations.current != 1 || k.active != 1 || commitCalls != 0 {
		t.Fatalf("prepare failure mutated live gen: current=%d active=%d commits=%d", e.generations.current, k.active, commitCalls)
	}

	// Activate (pointer-flip) failure leaves old gen live and never consumes authorization.
	k.activateErr = errors.New("injected activate failure")
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: goodPath}, commit, nil); err == nil {
		t.Fatal("activate failure succeeded")
	}
	k.activateErr = nil
	snap, err := f.store.Snapshot()
	if err != nil || snap.HighWater != 0 || snap.Active != nil || e.generations.current != 1 || k.active != 1 || commitCalls != 0 {
		t.Fatalf("pre-flip failure consumed authorization or changed live gen: snap=%+v current=%d active=%d commits=%d err=%v",
			snap, e.generations.current, k.active, commitCalls, err)
	}

	// Same signed assignment still activates and commits cleanly afterward.
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: goodPath}, commit, nil); err != nil {
		t.Fatalf("retry after pre-flip failure failed: %v", err)
	}
	snap, err = f.store.Snapshot()
	if err != nil || snap.HighWater != 1 || snap.Active == nil || snap.Active.Revision != "revision-1" || commitCalls != 1 {
		t.Fatalf("unexpected post-commit state: snap=%+v commits=%d err=%v", snap, commitCalls, err)
	}
}

func TestGenerationAssignment_PostPointerFlipStoreFailureRetryAndRestart(t *testing.T) {
	e, k := generationEnforcer(t)
	f := newGenAssignmentFixture(t)
	mod1 := wasmtest.ConstPolicy(1, &[3]uint32{})
	mod2 := wasmtest.ConstPolicy(0, &[3]uint32{})
	path1 := f.stage(t, "revision-1", mod1)
	path2 := f.stage(t, "revision-2", mod2)
	v1 := f.verify(t, 1, 1, mod1)
	v2 := f.verify(t, 2, 2, mod2)

	commitClock := f.clock
	commitClock.Trusted = false // force store.Commit to fail with assignment.ErrClock
	commitCalls := 0
	commit1 := func() error {
		commitCalls++
		return f.store.Commit(v1, "revision-1", commitClock)
	}

	// Pointer flips to gen 2, then store.Commit fails -> ErrActivationPending wrapping ErrClock.
	err := e.activateGenerationCandidate(generationCandidateSpec{path: path1}, commit1, nil)
	if !errors.Is(err, ErrActivationPending) || !errors.Is(err, assignment.ErrClock) {
		t.Fatalf("expected ErrActivationPending+ErrClock, got %v", err)
	}
	var uncertain interface{ ActivationUncertain() bool }
	if !errors.As(err, &uncertain) || !uncertain.ActivationUncertain() {
		t.Fatalf("expected ActivationUncertain() == true, got %T", err)
	}
	liveGen := e.generations.current
	if liveGen != 2 || k.active != 2 || e.generations.pending == nil {
		t.Fatalf("expected live gen 2 pending, got current=%d active=%d pending=%v", liveGen, k.active, e.generations.pending)
	}

	// Simulated restart before retry: reopened store still holds old durable state (no Active, HighWater 0).
	snap := f.reopenSnapshot(t)
	if snap.HighWater != 0 || snap.Active != nil {
		t.Fatalf("unpublished live generation leaked into durable store: %+v", snap)
	}

	// Different candidate refused while revision-1 is pending; no gen 3 allocated.
	preparedBefore := len(k.prepared)
	err = e.activateGenerationCandidate(generationCandidateSpec{path: path2}, func() error {
		return f.store.Commit(v2, "revision-2", f.clock)
	}, nil)
	if !errors.Is(err, ErrActivationPending) || !strings.Contains(err.Error(), path1) {
		t.Fatalf("expected pending path refusal naming %s, got %v", path1, err)
	}
	if len(k.prepared) != preparedBefore || e.generations.current != liveGen {
		t.Fatalf("pending path mismatch prepared a new generation: prepared=%d->%d current=%d", preparedBefore, len(k.prepared), e.generations.current)
	}

	// Tampering with staged immutable bytes refused before store.Commit.
	if err := os.WriteFile(path1, mod2, 0o600); err != nil {
		t.Fatal(err)
	}
	err = e.activateGenerationCandidate(generationCandidateSpec{path: path1}, commit1, nil)
	if !errors.Is(err, ErrActivationPending) || !strings.Contains(err.Error(), "bytes changed") || commitCalls != 1 {
		t.Fatalf("tampered revision invoked commit: err=%v commits=%d", err, commitCalls)
	}

	// Restoring original immutable bytes and valid clock resolves the SAME generation (no gen 3).
	if err := os.WriteFile(path1, mod1, 0o600); err != nil {
		t.Fatal(err)
	}
	commitClock = f.clock
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path1}, commit1, nil); err != nil {
		t.Fatalf("retry of original immutable revision failed: %v", err)
	}
	if e.generations.current != liveGen || e.generations.pending != nil || commitCalls != 2 {
		t.Fatalf("retry did not resolve same generation: current=%d pending=%v commits=%d", e.generations.current, e.generations.pending, commitCalls)
	}

	// Simulated restart after retry: durable store reflects revision-1 and HighWater 1; replay refused.
	snap = f.reopenSnapshot(t)
	if snap.HighWater != 1 || snap.Active == nil || snap.Active.Revision != "revision-1" {
		t.Fatalf("durable store missing committed revision-1: %+v", snap)
	}
	if err := f.store.Commit(v1, "revision-1", f.clock); !errors.Is(err, agentstore.ErrReplay) {
		t.Fatalf("expected ErrReplay after restart, got %v", err)
	}
}

func TestGenerationAssignment_DrainFailureAfterStoreCommitPreservesReplayMonotonicity(t *testing.T) {
	e, k := generationEnforcer(t)
	f := newGenAssignmentFixture(t)
	mod1 := wasmtest.ConstPolicy(1, &[3]uint32{})
	mod2 := wasmtest.ConstPolicy(0, &[3]uint32{})
	path1 := f.stage(t, "revision-1", mod1)
	path2 := f.stage(t, "revision-2", mod2)
	v1 := f.verify(t, 1, 1, mod1)
	v2 := f.verify(t, 2, 2, mod2)

	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path1}, func() error {
		return f.store.Commit(v1, "revision-1", f.clock)
	}, nil); err != nil {
		t.Fatalf("seq 1 activation failed: %v", err)
	}

	// seq 2 commits durably to agentstore (HighWater 1 -> 2), then drain fails.
	commit2Calls := 0
	commit2 := func() error {
		commit2Calls++
		return f.store.Commit(v2, "revision-2", f.clock)
	}
	k.drain = func(context.Context) error {
		return errors.New("injected drain timeout")
	}
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path2}, commit2, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
	}
	if commit2Calls != 1 || e.generations.pending == nil || !e.generations.pending.durable {
		t.Fatalf("expected durable commit recorded once before drain retry: calls=%d pending=%+v", commit2Calls, e.generations.pending)
	}

	// Retry clears drain without re-invoking store.Commit (avoids agentstore.ErrReplay).
	k.drain = nil
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path2}, commit2, nil); err != nil {
		t.Fatalf("drain retry failed: %v", err)
	}
	if commit2Calls != 1 || e.generations.pending != nil {
		t.Fatalf("store.Commit re-invoked or pending retained: calls=%d pending=%v", commit2Calls, e.generations.pending)
	}
	snap, err := f.store.Snapshot()
	if err != nil || snap.HighWater != 2 || snap.Active == nil || snap.Active.Revision != "revision-2" {
		t.Fatalf("unexpected durable state after drain retry: snap=%+v err=%v", snap, err)
	}
	if err := f.store.Commit(v2, "revision-2", f.clock); !errors.Is(err, agentstore.ErrReplay) {
		t.Fatalf("expected ErrReplay for seq 2, got %v", err)
	}
}
