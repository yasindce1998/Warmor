//go:build linux

package enforcer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/policybuild"
	"github.com/yasindce1998/warmor/internal/policyhost"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

// Phase 3.3 preparation harness: exercises the real standalone
// cmd/warmor-policy-host child (MaxHosts: 2) alongside a real agentstore.Store
// in both legacy and atomic-generation modes, while asserting that production
// refusal guards remain intact.
func TestSupervisedSignedAssignment_GuardsRemainIntact(t *testing.T) {
	c := supervisedConfig(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := signedCandidate(t, key, wasmtest.ConstPolicy(0, nil))
	want := &assignment.Policy{ID: "p", Version: 1}
	for _, tc := range []struct {
		name   string
		atomic bool
		want   error
	}{
		{"legacy", false, errSignedDaemonSupervisedUnsupported},
		{"atomic", true, errSignedDaemonSupervisedUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(context.Background(), path, &Options{
				AuditMode:         true,
				RequireLSM:        tc.atomic,
				AtomicGenerations: tc.atomic,
				PolicyVerifyKey:   pub,
				SupervisedBackend: &c,
				SignedAssignment:  want,
			})
			if !errors.Is(err, tc.want) || e != nil {
				t.Fatalf("expected %v, got e=%v err=%v", tc.want, e, err)
			}
		})
	}
}

func TestSupervisedSignedAssignment_HostLegacyAndAtomicLifecycle(t *testing.T) {
	modAllow, err := policybuild.Append(wasmtest.VersionedConstPolicy(0, 1), policybuild.Metadata{
		Compiler: "test-build-1", DefaultAction: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	modDeny, err := policybuild.Append(wasmtest.VersionedConstPolicy(1, 1), policybuild.Metadata{
		Compiler: "test-build-1", DefaultAction: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	pins := []string{assignment.Digest(modAllow), assignment.Digest(modDeny)}

	target := assignment.Target{Scope: "tenant/prod", Audience: "host-node-1"}
	assignPub, assignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := assignment.Trust{"deploy": assignment.Key{Public: assignPub, Target: target}}
	clock := assignment.Clock{Now: time.Unix(1800000001, 0), Trusted: true}
	verifyOpts := assignment.VerifyOptions{
		Target: target, Clock: clock, SupportedABIs: []uint32{1},
		AllowedCompilers: []string{"test-build-1"}, MaxLifetime: time.Hour,
	}
	makeVerified := func(t *testing.T, seq, ver uint64, compilerName string, mod []byte) (assignment.Policy, assignment.Verified) {
		t.Helper()
		d := assignment.Deployment{
			Format: assignment.Format, KeyID: "deploy", Target: target,
			Policy: assignment.Policy{
				ID: "policy", Version: ver, ABI: 1, Compiler: compilerName,
				SHA256: assignment.Digest(mod), Posture: assignment.Posture{Mode: "audit", DefaultAction: "allow"},
			},
			Sequence: seq, IssuedAt: 1800000000, ExpiresAt: 1800003600,
		}
		env, err := assignment.Sign(assignPriv, d)
		if err != nil {
			t.Fatal(err)
		}
		opts := verifyOpts
		if compilerName != "test-build-1" {
			opts.AllowedCompilers = []string{compilerName}
		}
		v, err := assignment.Verify(env, mod, trust, opts)
		if err != nil {
			t.Fatal(err)
		}
		return d.Policy, v
	}

	t.Run("legacy", func(t *testing.T) {
		c := supervisedConfig(t)
		c.TrustedDeclarationDigests = pins
		e, _, artKey := supervisedEnforcer(t, modAllow, c, false)
		root := t.TempDir()
		store, err := agentstore.Create(filepath.Join(root, "assignment.json"), target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })

		// Mismatched child-observed compiler metadata rejected before commit; old host stays live.
		oldHost := supervisedHost(t, e.evaluator)
		badPolicy, _ := makeVerified(t, 1, 1, "wrong-compiler", modDeny)
		badPath := signedCandidate(t, artKey, modDeny)
		if err := e.activatePolicy(badPath, &badPolicy, func() error {
			t.Fatal("mismatched compiler must not commit")
			return nil
		}, nil, nil); !errors.Is(err, assignment.ErrCompatibility) {
			t.Fatalf("expected ErrCompatibility, got %v", err)
		}
		if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 0 || e.evaluator != oldHost {
			t.Fatalf("rejected candidate mutated state: snap=%+v err=%v", snap, sErr)
		}

		// Valid assignment commits via child-observed metadata and retires old host.
		p1, v1 := makeVerified(t, 1, 1, "test-build-1", modDeny)
		path1 := signedCandidate(t, artKey, modDeny)
		if err := e.activatePolicy(path1, &p1, func() error {
			return store.Commit(v1, "revision-1", clock)
		}, nil, nil); err != nil {
			t.Fatalf("legacy supervised signed activation failed: %v", err)
		}
		if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 1 {
			t.Fatalf("expected HighWater 1, got %+v %v", snap, sErr)
		}
		if _, err := oldHost.Evaluate(context.Background(), nil); !errors.Is(err, policyhost.ErrClosed) {
			t.Fatalf("expected old host closed after swap, got %v", err)
		}
	})

	t.Run("atomic", func(t *testing.T) {
		c := supervisedConfig(t)
		c.TrustedDeclarationDigests = pins
		e, k, artKey := supervisedEnforcer(t, modAllow, c, true)
		root := t.TempDir()
		statePath := filepath.Join(root, "assignment.json")
		store, err := agentstore.Create(statePath, target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })

		// 1. Metadata mismatch rejected by child-observed check before Prepare; no host leak, HighWater 0.
		oldHost := supervisedHost(t, e.evaluator)
		badPolicy, _ := makeVerified(t, 1, 1, "wrong-compiler", modDeny)
		badPath := signedCandidate(t, artKey, modDeny)
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  badPath,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, badPolicy) },
		}, func() error {
			t.Fatal("mismatched compiler must not commit")
			return nil
		}, nil); !errors.Is(err, assignment.ErrCompatibility) {
			t.Fatalf("expected ErrCompatibility, got %v", err)
		}
		if e.generations.current != 1 || len(k.prepared) != 1 || e.evaluator != oldHost {
			t.Fatalf("rejected candidate touched generation state: current=%d prepared=%d", e.generations.current, len(k.prepared))
		}

		// 2. seq 1 flips pointer to gen 2, then store.Commit fails with ErrClock -> ErrActivationPending.
		// MaxHosts=2 keeps oldHost (gen 1) and newHost (gen 2) bounded without spawning a 3rd host.
		p1, v1 := makeVerified(t, 1, 1, "test-build-1", modDeny)
		path1 := signedCandidate(t, artKey, modDeny)
		commitClock := clock
		commitClock.Trusted = false
		commit1Calls := 0
		commit1 := func() error {
			commit1Calls++
			return store.Commit(v1, "revision-1", commitClock)
		}
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  path1,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, p1) },
		}, commit1, nil); !errors.Is(err, ErrActivationPending) || !errors.Is(err, assignment.ErrClock) {
			t.Fatalf("expected ErrActivationPending+ErrClock, got %v", err)
		}
		// Reopen store before retry -> still HighWater 0 (old durable state).
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		store, err = agentstore.Open(statePath, target)
		if err != nil {
			t.Fatal(err)
		}
		if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 0 {
			t.Fatalf("unpublished live generation leaked into store: %+v %v", snap, sErr)
		}
		// Submitting seq 2 while seq 1 is pending is refused without spawning a 3rd host.
		p2, v2 := makeVerified(t, 2, 2, "test-build-1", modAllow)
		path2 := signedCandidate(t, artKey, modAllow)
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  path2,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, p2) },
		}, func() error { return store.Commit(v2, "revision-2", clock) }, nil); !errors.Is(err, ErrActivationPending) {
			t.Fatalf("expected pending refusal for seq 2, got %v", err)
		}
		// Restore valid clock and retry seq 1 -> commits once, drains & closes oldHost.
		commitClock = clock
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  path1,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, p1) },
		}, commit1, nil); err != nil {
			t.Fatalf("seq 1 retry failed: %v", err)
		}
		if commit1Calls != 2 || e.generations.pending != nil {
			t.Fatalf("unexpected retry outcome: commits=%d pending=%v", commit1Calls, e.generations.pending)
		}
		if _, err := oldHost.Evaluate(context.Background(), nil); !errors.Is(err, policyhost.ErrClosed) {
			t.Fatalf("old host not closed after drain: %v", err)
		}

		// 3. Drain failure after durable seq 2 store.Commit does not re-invoke commit (no ErrReplay).
		gen2Host := supervisedHost(t, e.evaluator)
		commit2Calls := 0
		commit2 := func() error {
			commit2Calls++
			return store.Commit(v2, "revision-2", clock)
		}
		k.drain = func(context.Context) error { return errors.New("injected drain failure") }
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  path2,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, p2) },
		}, commit2, nil); !errors.Is(err, ErrActivationPending) {
			t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
		}
		k.drain = nil
		if err := e.activateGenerationCandidate(generationCandidateSpec{
			path:  path2,
			check: func(ev Evaluator) error { return e.checkAssignment(ev, p2) },
		}, commit2, nil); err != nil {
			t.Fatalf("seq 2 drain retry failed: %v", err)
		}
		if commit2Calls != 1 || e.generations.pending != nil {
			t.Fatalf("seq 2 commit re-invoked after durable success: calls=%d pending=%v", commit2Calls, e.generations.pending)
		}
		if _, err := gen2Host.Evaluate(context.Background(), nil); !errors.Is(err, policyhost.ErrClosed) {
			t.Fatalf("gen2 host not closed after drain retry: %v", err)
		}
		if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 2 {
			t.Fatalf("expected HighWater 2, got %+v %v", snap, sErr)
		}
		// Replay refused.
		if err := store.Commit(v2, "revision-2", clock); !errors.Is(err, agentstore.ErrReplay) {
			t.Fatalf("expected ErrReplay for seq 2, got %v", err)
		}
	})
}
