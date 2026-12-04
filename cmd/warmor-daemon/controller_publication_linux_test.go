package main

import (
	"context"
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

func TestControllerPublicationManagerRotationAndRevocation(t *testing.T) {
	testControllerPublicationManager(t, false)
}

func TestControllerPublicationManagerStartupHonorsEnrollmentFloor(t *testing.T) {
	testControllerPublicationManager(t, true)
}

func testControllerPublicationManager(t *testing.T, coldStart bool) {
	t.Helper()
	oldKey, oldPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey, newPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "audit-test", Namespace: "security", Name: "effective"}
	state := t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(t.TempDir(), "trust.json")
	setTrust := func(revision uint64, keys map[string]ed25519.PublicKey) {
		t.Helper()
		if err := agentstore.WithConfigurationLock(trustPath+".lock", func() error {
			next := trustPath + ".next"
			writeJSON(t, next, map[string]any{"version": 1, "target": target, "era": "first", "revision": revision, "keys": keys})
			return os.Rename(next, trustPath)
		}); err != nil {
			t.Fatal(err)
		}
	}
	setTrust(1, map[string]ed25519.PublicKey{"old": oldKey})
	trust, err := publication.LoadTrustRevision(trustPath, target)
	if err != nil {
		t.Fatal(err)
	}
	minimum := uint64(1)
	if coldStart {
		minimum = 2
	}
	store, err := publication.EnrollCheckpointStore(state, trust, minimum)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	root := t.TempDir()
	manager := &controllerPublicationManager{store: store, target: target, projection: root, trustPath: trustPath}
	wasm, err := policybuild.Append(wasmtest.VersionedConstPolicy(0, 3), policybuild.Metadata{Compiler: "test-build", DefaultAction: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	journal := []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	publish := func(dir string, seq uint64, id string, key ed25519.PrivateKey) string {
		t.Helper()
		p := publication.Publication{Format: publication.Format, Target: target, Era: "first", KeyID: id,
			Sequence: seq, Epoch: nodereceipt.Digest([]byte(dir)), Revision: "effective:fixture",
			ArtifactDigest: nodereceipt.Digest(wasm), SnapshotDigest: nodereceipt.Digest(journal), Compiler: "controller/test",
			ArtifactCompiler: "test-build", ABI: 3, DefaultAction: "allow", Posture: publication.Posture{Audit: true}, Sources: []publication.Source{}}
		wire, err := publication.Sign(key, p, wasm, journal)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, dir)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{publication.DataKey: wire, "policy.wasm": wasm} {
			if err := os.WriteFile(filepath.Join(path, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(dir, filepath.Join(root, "..next")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(root, "..next"), filepath.Join(root, "..data")); err != nil {
			t.Fatal(err)
		}
		return nodereceipt.Digest(wire)
	}
	publish("first", 1, "old", oldPrivate)
	ctx := context.Background()
	opts := &enforcer.Options{Platform: &signedTestPlatform{}, MetricsBindAddress: "127.0.0.1", MetricsPort: -1, AuditMode: true}
	if coldStart {
		e, err := manager.initialize(ctx, opts)
		if e != nil {
			_ = e.Close()
		}
		if !errors.Is(err, publication.ErrReplay) || e != nil {
			t.Fatalf("cold startup accepted a valid signature below the enrolled floor: %v", err)
		}
		if floor, err := store.InstallTrust(trust); err != nil || floor.Sequence != minimum || floor.ID != "" {
			t.Fatalf("replayed projection changed the enrollment checkpoint: %+v (%v)", floor, err)
		}
		id := publish("current", minimum, "old", oldPrivate)
		e, err = manager.initialize(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if v, err := store.Recover(trust); err != nil || v.Checkpoint().ID != id {
			t.Fatalf("cold startup did not commit the exact admissible projection: %v", err)
		}
		return
	}
	e, err := manager.initialize(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	setTrust(2, map[string]ed25519.PublicKey{"old": oldKey, "new": newKey})
	if err := manager.start(e); !errors.Is(err, publication.ErrTrust) {
		t.Fatalf("startup raced a trust replacement: %v", err)
	}
	newID := publish("second", 2, "new", newPrivate)
	if blocked, err := manager.reconcile(e); blocked || err != nil {
		t.Fatalf("rotation failed: blocked=%t, %v", blocked, err)
	}
	v, err := store.Recover(manager.trust)
	if err != nil || v.Checkpoint().ID != newID {
		t.Fatalf("rotation did not durably commit the new envelope: %v", err)
	}
	setTrust(3, map[string]ed25519.PublicKey{"new": newKey})
	publish("rollback", 1, "old", oldPrivate)
	if blocked, err := manager.reconcile(e); blocked || !errors.Is(err, publication.ErrSignature) {
		t.Fatalf("retired projection interfered with authorized local evaluator: blocked=%t, %v", blocked, err)
	}
	setTrust(4, map[string]ed25519.PublicKey{})
	if blocked, err := manager.reconcile(e); !blocked || !errors.Is(err, publication.ErrSignature) {
		t.Fatalf("revocation did not stop reporting: blocked=%t, %v", blocked, err)
	}
	if _, _, err := manager.receipt(e)(); !errors.Is(err, publication.ErrTrust) {
		t.Fatalf("revoked evaluator could report: %v", err)
	}
}
