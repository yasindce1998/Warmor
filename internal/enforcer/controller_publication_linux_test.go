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

func TestSignedControllerActivationAndRecovery(t *testing.T) {
	isolateCacheDir(t)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "install-a", Namespace: "warmor", Name: "effective"}
	trust, err := publication.NewTrustRevision(publication.Trust{Target: target, Era: "initial", Keys: map[string]ed25519.PublicKey{"signer": public}}, 1)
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
	artifact, err := policybuild.Append(wasmtest.VersionedConstPolicy(0, 3), policybuild.Metadata{Compiler: "test-build", DefaultAction: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	journal := []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	verify := func(seq uint64, abi uint32, epoch string) publication.Verified {
		t.Helper()
		p := publication.Publication{Format: publication.Format, Target: target, Era: "initial", KeyID: "signer",
			Sequence: seq, Epoch: nodereceipt.Digest([]byte(epoch)), Revision: "effective:fixture",
			ArtifactDigest: nodereceipt.Digest(artifact), SnapshotDigest: nodereceipt.Digest(journal), Compiler: "controller/test",
			ArtifactCompiler: "test-build", ABI: abi, DefaultAction: "allow", Posture: publication.Posture{Audit: true}, Sources: []publication.Source{}}
		wire, err := publication.Sign(private, p, artifact, journal)
		if err != nil {
			t.Fatal(err)
		}
		floor, err := store.InstallTrust(trust)
		if err != nil {
			t.Fatal(err)
		}
		v, err := publication.VerifyArtifact(wire, artifact, trust.VerificationTrust(), floor)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	commit := func(v publication.Verified) func() error { return func() error { return store.Commit(v, trust) } }
	options := func() *Options {
		return &Options{Platform: &activationBootPlatform{pm: &fakePolicyMap{}}, AuditMode: true, MetricsPort: -1}
	}
	first := verify(1, 3, "first")
	e, err := NewControllerPublication(context.Background(), first, options(), commit(first))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if _, _, err := e.SignedControllerReceipt(); err == nil {
		t.Fatal("not-yet-running evaluator acknowledged")
	}
	if err := e.ReloadPolicy(); err == nil {
		t.Fatal("unsigned out-of-band reload accepted")
	}
	invalid := verify(2, 1, "bad-ABI")
	if err := e.ActivateControllerPublication(invalid, func() error {
		t.Error("incompatible candidate reached commit")
		return nil
	}); err == nil {
		t.Fatal("incompatible candidate activated")
	}
	second := verify(2, 3, "second")
	failure := errors.New("failed durable commit")
	if err := e.ActivateControllerPublication(second, func() error { return failure }); !errors.Is(err, failure) || e.activation.SignedPublicationID != first.Checkpoint().ID {
		t.Fatalf("failed commit changed activation: %v, %v", err, e.activation.SignedPublicationID)
	}
	if err := e.ActivateControllerPublication(second, commit(second)); err != nil {
		t.Fatal(err)
	}
	if e.activation.SignedPublicationID != second.Checkpoint().ID || e.activation.Digest != nodereceipt.Digest(artifact) {
		t.Fatal("same-byte activation did not advance exact identity")
	}
	third := verify(3, 3, "third")
	if err := e.ActivateControllerPublication(third, func() error { return publication.ErrIndeterminate }); !errors.Is(err, publication.ErrIndeterminate) || e.activation.Digest != "" || !e.controllerFault.Load() {
		t.Fatalf("uncertain durable commit left acknowledged policy: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = publication.OpenCheckpointStore(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := store.Recover(trust)
	if err != nil || recovered.Checkpoint() != second.Checkpoint() {
		t.Fatalf("recovered wrong durable candidate: %v, %v", recovered.Checkpoint(), err)
	}
	restarted, err := NewControllerPublication(context.Background(), recovered, options(), commit(recovered))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.activation.SignedPublicationID != second.Checkpoint().ID {
		t.Fatal("restarted evaluator did not retain exact durable identity")
	}
}
