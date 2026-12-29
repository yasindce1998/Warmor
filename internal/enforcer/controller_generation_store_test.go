//go:build linux

package enforcer

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"

	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/policybuild"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

type controllerGenFixture struct {
	target  publication.Target
	trust   publication.TrustRevision
	priv    ed25519.PrivateKey
	dir     string
	store   *publication.CheckpointStore
	journal []byte
}

func newControllerGenFixture(t *testing.T) *controllerGenFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "install-gen", Namespace: "warmor", Name: "effective"}
	trust, err := publication.NewTrustRevision(publication.Trust{
		Target: target, Era: "e1", Keys: map[string]ed25519.PublicKey{"signer": pub},
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := publication.EnrollCheckpointStore(dir, trust, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &controllerGenFixture{
		target:  target,
		trust:   trust,
		priv:    priv,
		dir:     dir,
		store:   store,
		journal: []byte(`{"version":1,"watchNamespace":"","sources":[]}`),
	}
}

func (f *controllerGenFixture) signAndVerify(t *testing.T, seq uint64, abi uint32, action int32, epoch string) publication.Verified {
	t.Helper()
	art, err := policybuild.Append(wasmtest.VersionedConstPolicy(action, 3), policybuild.Metadata{
		Compiler: "test-build", DefaultAction: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	p := publication.Publication{
		Format: publication.Format, Target: f.target, Era: "e1", KeyID: "signer",
		Sequence: seq, Epoch: nodereceipt.Digest([]byte(epoch)), Revision: "effective:fixture",
		ArtifactDigest: nodereceipt.Digest(art), SnapshotDigest: nodereceipt.Digest(f.journal),
		Compiler: "controller/test", ArtifactCompiler: "test-build", ABI: abi,
		DefaultAction: "allow", Posture: publication.Posture{Audit: true}, Sources: []publication.Source{},
	}
	wire, err := publication.Sign(f.priv, p, art, f.journal)
	if err != nil {
		t.Fatal(err)
	}
	floor, err := f.store.InstallTrust(f.trust)
	if err != nil {
		t.Fatal(err)
	}
	v, err := publication.VerifyArtifact(wire, art, f.trust.VerificationTrust(), floor)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f *controllerGenFixture) reopen(t *testing.T) {
	t.Helper()
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := publication.OpenCheckpointStore(f.dir, f.target)
	if err != nil {
		t.Fatal(err)
	}
	f.store = st
}

func (f *controllerGenFixture) specFor(e *Enforcer, v publication.Verified) generationCandidateSpec {
	m := nodereceipt.ManifestForPublication(v)
	return generationCandidateSpec{
		path:   controllerPolicyName,
		data:   v.Artifact(),
		check:  func(ev Evaluator) error { return checkControllerPublication(ev, m) },
		onSwap: func() { e.setControllerActivation(m) },
	}
}

// Phase 3.2 preparation harness: exercises real publication.CheckpointStore
// against Enforcer.activateGenerationCandidate while confirming the production
// errSignedControllerAuditOnly refusal guard remains intact.
func TestControllerGeneration_InvalidStaleAndRestartRecovery(t *testing.T) {
	isolateCacheDir(t)
	f := newControllerGenFixture(t)
	v1 := f.signAndVerify(t, 1, 3, 0, "ep-1")

	// Production refusal guard must remain intact.
	if e, err := NewControllerPublication(context.Background(), v1, &Options{
		Platform: &activationBootPlatform{pm: &fakePolicyMap{}}, AuditMode: true, AtomicGenerations: true, MetricsPort: -1,
	}, func() error { return f.store.Commit(v1, f.trust) }); !errors.Is(err, errSignedControllerAuditOnly) || e != nil {
		t.Fatalf("production signed controller + atomic generations guard changed: e=%v err=%v", e, err)
	}

	// Commit seq 1 as baseline durable state on a legacy-initialized test enforcer
	// wired with generationDispatch so we exercise the real CheckpointStore boundary.
	e, err := NewControllerPublication(context.Background(), v1, &Options{
		Platform: &activationBootPlatform{pm: &fakePolicyMap{}}, AuditMode: true, MetricsPort: -1,
	}, func() error { return f.store.Commit(v1, f.trust) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	k := &orderingKernel{}
	e.generations = &generationDispatch{
		states:  map[uint64]*evaluationGeneration{1: {id: 1, evaluator: e.evaluator, backend: e.ownedBackend(), cache: e.cache, policyID: e.policyID}},
		current: 1,
		next:    1,
		kernel:  k,
	}
	e.policyGen.Store(1)

	// 1. Invalid candidate (ABI mismatch) rejected before Prepare; no fault, no kernel ops, seq 1 retained.
	bad := f.signAndVerify(t, 2, 1, 1, "ep-bad-abi")
	if err := e.activateGenerationCandidate(f.specFor(e, bad), func() error {
		t.Fatal("invalid candidate must not invoke CheckpointStore.Commit")
		return nil
	}, nil); err == nil {
		t.Fatal("invalid ABI candidate accepted")
	}
	if len(k.order) != 0 || e.controllerFault.Load() || e.generations.current != 1 || e.activation.SignedPublicationID != v1.Checkpoint().ID {
		t.Fatalf("invalid candidate mutated state: ops=%v fault=%v gen=%d id=%s",
			k.order, e.controllerFault.Load(), e.generations.current, e.activation.SignedPublicationID)
	}

	// 2. Post-pointer-flip store failure on seq 2 -> ErrActivationPending, no controllerFault.
	v2 := f.signAndVerify(t, 2, 3, 1, "ep-2")
	v3 := f.signAndVerify(t, 3, 3, 0, "ep-3")
	failCommit := true
	commit2Calls := 0
	commit2 := func() error {
		commit2Calls++
		if failCommit {
			return errors.New("injected checkpoint store failure")
		}
		return f.store.Commit(v2, f.trust)
	}
	if err := e.activateGenerationCandidate(f.specFor(e, v2), commit2, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on commit failure, got %v", err)
	}
	if e.controllerFault.Load() || e.generations.current != 2 || e.generations.pending == nil {
		t.Fatalf("unexpected pending state: fault=%v current=%d pending=%v", e.controllerFault.Load(), e.generations.current, e.generations.pending)
	}

	// Reopening CheckpointStore before retry still recovers last durable seq 1 (not unpublished live seq 2).
	f.reopen(t)
	rec, err := f.store.Recover(f.trust)
	if err != nil || rec.Checkpoint() != v1.Checkpoint() {
		t.Fatalf("reopened store leaked unpublished seq 2: rec=%v err=%v", rec.Checkpoint(), err)
	}

	// Retrying with different bytes (seq 3) while seq 2 is pending is refused without calling commit.
	if err := e.activateGenerationCandidate(f.specFor(e, v3), func() error {
		t.Fatal("different candidate must not invoke commit while pending")
		return nil
	}, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on mismatched pending retry, got %v", err)
	}

	// Restoring exact seq 2 resolves commit once, clears pending, and advances CheckpointStore to seq 2.
	failCommit = false
	if err := e.activateGenerationCandidate(f.specFor(e, v2), commit2, nil); err != nil {
		t.Fatalf("seq 2 retry failed: %v", err)
	}
	if commit2Calls != 2 || e.generations.pending != nil || e.generations.current != 2 {
		t.Fatalf("unexpected post-retry state: commits=%d pending=%v current=%d", commit2Calls, e.generations.pending, e.generations.current)
	}

	// Stale seq 1 commit is rejected by CheckpointStore after seq 2 is durable.
	if err := f.store.Commit(v1, f.trust); err == nil {
		t.Fatal("stale publication seq 1 committed after seq 2")
	}

	// 3. Drain failure after durable seq 3 commit does not re-invoke commit on retry;
	// restarted enforcer recovers exact seq 3 SignedPublicationID and Digest.
	commit3Calls := 0
	commit3 := func() error {
		commit3Calls++
		return f.store.Commit(v3, f.trust)
	}
	k.drain = func(context.Context) error { return errors.New("injected drain timeout") }
	if err := e.activateGenerationCandidate(f.specFor(e, v3), commit3, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
	}
	if commit3Calls != 1 || e.controllerFault.Load() {
		t.Fatalf("unexpected drain-pending state: commits=%d fault=%v", commit3Calls, e.controllerFault.Load())
	}
	k.drain = nil
	if err := e.activateGenerationCandidate(f.specFor(e, v3), commit3, nil); err != nil {
		t.Fatalf("drain retry failed: %v", err)
	}
	if commit3Calls != 1 || e.generations.pending != nil {
		t.Fatalf("commit re-invoked after durable success: commits=%d pending=%v", commit3Calls, e.generations.pending)
	}

	// Reopen store and verify recovered identity matches seq 3.
	f.reopen(t)
	rec, err = f.store.Recover(f.trust)
	if err != nil || rec.Checkpoint() != v3.Checkpoint() {
		t.Fatalf("recovered wrong durable checkpoint: %v %v", rec.Checkpoint(), err)
	}
	restarted, err := NewControllerPublication(context.Background(), rec, &Options{
		Platform: &activationBootPlatform{pm: &fakePolicyMap{}}, AuditMode: true, MetricsPort: -1,
	}, func() error { return f.store.Commit(rec, f.trust) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if restarted.activation.SignedPublicationID != v3.Checkpoint().ID || restarted.activation.Digest != nodereceipt.Digest(v3.Artifact()) {
		t.Fatalf("restarted receipt identity mismatch: %+v", restarted.activation)
	}
}
