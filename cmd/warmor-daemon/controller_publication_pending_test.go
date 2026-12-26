//go:build linux

package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/policybuild"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

func TestControllerPublicationManager_RetriesPendingBeforeNewProjection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "pending-test", Namespace: "security", Name: "effective"}
	state := t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(t.TempDir(), "trust.json")
	if err := agentstore.WithConfigurationLock(trustPath+".lock", func() error {
		next := trustPath + ".next"
		writeJSON(t, next, map[string]any{"version": 1, "target": target, "era": "e1", "revision": 1, "keys": map[string]ed25519.PublicKey{"k1": pub}})
		return os.Rename(next, trustPath)
	}); err != nil {
		t.Fatal(err)
	}
	trust, err := publication.LoadTrustRevision(trustPath, target)
	if err != nil {
		t.Fatal(err)
	}
	store, err := publication.EnrollCheckpointStore(state, trust, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	proj := t.TempDir()
	journal := []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	publish := func(dir string, seq uint64, action int32) {
		t.Helper()
		wasm, err := policybuild.Append(wasmtest.VersionedConstPolicy(action, 3), policybuild.Metadata{Compiler: "test-build", DefaultAction: "allow"})
		if err != nil {
			t.Fatal(err)
		}
		p := publication.Publication{
			Format: publication.Format, Target: target, Era: "e1", KeyID: "k1",
			Sequence: seq, Epoch: nodereceipt.Digest([]byte(dir)), Revision: "effective:fixture",
			ArtifactDigest: nodereceipt.Digest(wasm), SnapshotDigest: nodereceipt.Digest(journal),
			Compiler: "controller/test", ArtifactCompiler: "test-build", ABI: 3,
			DefaultAction: "allow", Posture: publication.Posture{Audit: true}, Sources: []publication.Source{},
		}
		wire, err := publication.Sign(priv, p, wasm, journal)
		if err != nil {
			t.Fatal(err)
		}
		sub := filepath.Join(proj, dir)
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{publication.DataKey: wire, "policy.wasm": wasm} {
			if err := os.WriteFile(filepath.Join(sub, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(dir, filepath.Join(proj, "..next")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(proj, "..next"), filepath.Join(proj, "..data")); err != nil {
			t.Fatal(err)
		}
	}

	m := &controllerPublicationManager{store: store, target: target, trustPath: trustPath, projection: proj}
	if _, err := m.install(); err != nil {
		t.Fatalf("install trust: %v", err)
	}
	// Publish seq 2; simulate ErrActivationPending on first attempt.
	publish("rev-2", 2, 0)
	var seen []uint64
	err = m.reconcileWith(func(v publication.Verified, _ func() error) error {
		seen = append(seen, v.Checkpoint().Sequence)
		return errors.Join(enforcer.ErrActivationPending, errors.New("injected commit failure"))
	})
	if !errors.Is(err, enforcer.ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	if !m.blocked || m.pending == nil {
		t.Fatalf("expected blocked=true and pending set, got blocked=%v pending=%v", m.blocked, m.pending)
	}
	// Receipt reads must fail while blocked/pending.
	if _, _, rErr := m.receipt(nil)(); !errors.Is(rErr, publication.ErrTrust) {
		t.Fatalf("expected ErrTrust while pending, got %v", rErr)
	}

	// Advance projection to seq 3 while seq 2 is still pending; reconcile must retry seq 2 first.
	publish("rev-3", 3, 1)
	seen = nil
	err = m.reconcileWith(func(v publication.Verified, commit func() error) error {
		seen = append(seen, v.Checkpoint().Sequence)
		return commit()
	})
	if err != nil {
		t.Fatalf("pending retry failed: %v", err)
	}
	if len(seen) != 1 || seen[0] != 2 {
		t.Fatalf("expected only pending seq 2 to be retried, got %v", seen)
	}
	if m.pending != nil || m.blocked {
		t.Fatalf("expected pending cleared and blocked=false after recovery, got pending=%v blocked=%v", m.pending, m.blocked)
	}

	// Next reconcile tick picks up seq 3 and commits cleanly.
	seen = nil
	err = m.reconcileWith(func(v publication.Verified, commit func() error) error {
		seen = append(seen, v.Checkpoint().Sequence)
		return commit()
	})
	if err != nil {
		t.Fatalf("seq 3 activation failed: %v", err)
	}
	if len(seen) != 1 || seen[0] != 3 {
		t.Fatalf("expected seq 3 on next reconcile tick, got %v", seen)
	}
}
