package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/policybuild"
	"github.com/yasindce1998/warmor/internal/wasm/wasmtest"
)

func TestSignedControllerJournalRotationAndReservation(t *testing.T) {
	stubReceiptCompile(t)
	api := newFakeAPI()
	ctl := newTestController(t, api, Options{CacheDir: "not-trusted-in-signed-mode"})
	ctx := context.Background()
	oldPub, oldKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "installation-a", Namespace: ctl.opts.ConfigMapNamespace, Name: ctl.opts.ConfigMapName, WatchNamespace: ctl.opts.Namespace}
	trust := func(revision uint64, keys map[string]ed25519.PublicKey) publication.TrustRevision {
		t.Helper()
		r, err := publication.NewTrustRevision(publication.Trust{Target: target, Era: "era-a", Keys: keys}, revision)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	initial := trust(1, map[string]ed25519.PublicKey{"old": oldPub})
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := publication.EnrollCheckpointStore(dir, initial, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := ctl.EnableSigning("old", oldKey, initial, store); err != nil {
		t.Fatal(err)
	}
	defaultWASM, err := policybuild.Append(wasmtest.VersionedConstPolicy(0, 3), policybuild.Metadata{Compiler: compiler.Identity, DefaultAction: "allow"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ctl.opts.DefaultPolicyPath, defaultWASM, 0o600); err != nil {
		t.Fatal(err)
	}
	const cmKey = "warmor-system/warmor-effective-policy"
	reconcile := func(c *Controller) {
		t.Helper()
		if _, err := c.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *Controller, sequence uint64, sources int) nodereceipt.Manifest {
		t.Helper()
		cm := api.configMaps[cmKey]
		v, err := c.verifySignedPublication(cm)
		if err != nil || v.Checkpoint().Sequence != sequence {
			t.Fatalf("wrong publication at sequence %d: %+v (%v)", sequence, v.Checkpoint(), err)
		}
		m, err := c.publishedManifest(ctx)
		if err != nil || len(m.Sources) != sources || m.SignedPublicationID != v.Checkpoint().ID || cm.Data[nodereceipt.ManifestDataKey] != "" {
			t.Fatalf("wrong signed receipt claim: %+v (%v)", m, err)
		}
		return m
	}
	reconcile(ctl)
	read(ctl, 7, 0)
	cr := testCR("alpha", nil)
	api.addCR(cr)
	compile := compilePolicy
	compilePolicy = func(ctx context.Context, p *compiler.Policy, yaml []byte, cache string) ([]byte, error) {
		if cache != "" {
			t.Fatal("signed reconcile reused the unsigned disk cache")
		}
		return compile(ctx, p, yaml, cache)
	}
	reconcile(ctl)
	before := read(ctl, 8, 1)
	// Mutating the accepted journal and its unsigned checksum cannot make the
	// controller re-sign a substituted source on an invalid desired edit.
	cm := api.configMaps[cmKey]
	originalJournal := cm.Data[SnapshotDataKey]
	var journal sourceSnapshot
	if err := json.Unmarshal([]byte(originalJournal), &journal); err != nil {
		t.Fatal(err)
	}
	journal.Sources[0].Generation++
	mutated, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	cm.Data[SnapshotDataKey] = string(mutated)
	cm.Metadata.Annotations[AnnotationSnapshotSHA] = digest(mutated)
	cr.Metadata.Generation++
	cr.Spec.Selector = &Selector{}
	if _, err := ctl.Reconcile(ctx); !errors.Is(err, publication.ErrContent) {
		t.Fatalf("substituted journal accepted: %v", err)
	}
	cm.Data[SnapshotDataKey] = originalJournal
	cm.Metadata.Annotations[AnnotationSnapshotSHA] = digest([]byte(originalJournal))
	if _, err := New(ctl.kube, ctl.opts).Reconcile(ctx); err == nil {
		t.Fatal("unsigned controller overwrote a signed publication")
	}
	rotated := New(ctl.kube, ctl.opts)
	if err := rotated.EnableSigning("new", newKey, trust(2, map[string]ed25519.PublicKey{"old": oldPub, "new": newPub}), store); err != nil {
		t.Fatal(err)
	}
	reconcile(rotated)
	after := read(rotated, 9, 1)
	if after.Digest != before.Digest || after.SignedPublicationID == before.SignedPublicationID || after.PublicationEpoch == before.PublicationEpoch || cr.Status.Phase != PhasePending {
		t.Fatal("same-byte signer rotation or unsupported selector state is incorrect")
	}
	if !bytes.Equal(api.configMaps[cmKey].BinaryData[PolicyDataKey], cm.BinaryData[PolicyDataKey]) {
		t.Fatal("rotation replaced the artifact of the retained generation")
	}
	reconcile(rotated)
	read(rotated, 9, 1)
	// A failed request may have been delivered. A restart must not reuse
	// its reserved sequence or accept the previously served journal as current.
	cr.Metadata.Generation++
	cr.Spec.Selector = nil
	api.configMapWriteError = http.StatusInternalServerError
	if _, err := rotated.Reconcile(ctx); err == nil {
		t.Fatal("failed publication request reported success")
	}
	api.configMapWriteError = 0
	floor, err := store.InstallTrust(rotated.signing.trust)
	if err != nil || floor.Sequence != 10 {
		t.Fatalf("failed request reused or lost its reservation: %+v (%v)", floor, err)
	}
	if _, err := rotated.Reconcile(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("publish after ambiguous write did not require recovery: %v", err)
	}
	if _, err := rotated.publishedManifest(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("stale ConfigMap could still solicit receipts: %v", err)
	}
}
