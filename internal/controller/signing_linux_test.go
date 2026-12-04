package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/kube"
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
	// Fresh enrollment must not bless an unsigned ConfigMap at the signed target.
	api.configMaps[cmKey] = &ConfigMap{BinaryData: map[string][]byte{PolicyDataKey: defaultWASM}}
	if _, err := ctl.Reconcile(ctx); err == nil {
		t.Fatal("signed controller imported an unsigned ConfigMap")
	}
	floor, err := store.InstallTrust(initial)
	if err != nil || floor.Sequence != 7 || floor.ID != "" {
		t.Fatalf("unsigned input advanced the ledger: %+v (%v)", floor, err)
	}
	delete(api.configMaps, cmKey)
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
	// A failed response may follow a successful write. The exact candidate on
	// the server can be reused by a replacement controller without re-signing.
	cr.Metadata.Generation++
	cr.Spec.Selector = nil
	api.configMapReplyError = http.StatusInternalServerError
	if _, err := rotated.Reconcile(ctx); err == nil {
		t.Fatal("failed publication response reported success")
	}
	api.configMapReplyError = 0
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := publication.OpenCheckpointStore(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := New(ctl.kube, ctl.opts)
	if err := restarted.EnableSigning("new", newKey, rotated.signing.trust, reopened); err != nil {
		t.Fatal(err)
	}
	committed := read(restarted, 10, 1)
	reconcile(restarted)
	if got := read(restarted, 10, 1); got.ID() != committed.ID() {
		t.Fatal("restart changed the exact publication after a failed response")
	}
	// A competing update changes the API precondition, even if it only edits
	// metadata. The unpublished reservation is still consumed and fences reuse.
	cr.Metadata.Generation++
	api.afterPolicyList = func() {
		api.rv++
		api.configMaps[cmKey].Metadata.ResourceVersion = fmt.Sprint(api.rv)
	}
	var conflict *kube.StatusError
	if _, err := restarted.Reconcile(ctx); !errors.As(err, &conflict) || conflict.Code != http.StatusConflict {
		t.Fatalf("stale publication request did not conflict: %v", err)
	}
	floor, err = reopened.InstallTrust(rotated.signing.trust)
	if err != nil || floor.Sequence != 11 || floor.ID == committed.SignedPublicationID {
		t.Fatalf("conflicted write reused or lost its reservation: %+v (%v)", floor, err)
	}
	if _, err := restarted.Reconcile(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("publish after conflict did not require recovery: %v", err)
	}
	if _, err := restarted.publishedManifest(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("stale ConfigMap could still solicit receipts: %v", err)
	}
	delete(api.configMaps, cmKey)
	if _, err := restarted.Reconcile(ctx); err == nil || api.configMaps[cmKey] != nil {
		t.Fatalf("missing reserved publication was replaced: %v", err)
	}
	if got, err := reopened.InstallTrust(rotated.signing.trust); err != nil || got != floor {
		t.Fatalf("missing ConfigMap advanced the reservation: %+v (%v)", got, err)
	}
}

// Stop at the boundary between the durable reservation and the first API
// write. Use the real store so the replacement reads the floor from disk.
type stopAfterReservation struct {
	*publication.CheckpointStore
}

var errStoppedAfterReservation = errors.New("test stop after durable reservation")

func (s stopAfterReservation) Commit(v publication.Verified, trust publication.TrustRevision) error {
	if err := s.CheckpointStore.Commit(v, trust); err != nil {
		return err
	}
	return errStoppedAfterReservation
}

func TestSignedControllerRestartAfterReservationBeforeWrite(t *testing.T) {
	stubReceiptCompile(t)
	ctx := context.Background()
	api := newFakeAPI()
	cr := testCR("alpha", nil)
	api.addCR(cr)
	ctl := newTestController(t, api, Options{})
	target := publication.Target{
		InstallationID: "installation-a", Namespace: ctl.opts.ConfigMapNamespace,
		Name: ctl.opts.ConfigMapName, WatchNamespace: ctl.opts.Namespace,
	}
	pubKey, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := publication.NewTrustRevision(publication.Trust{
		Target: target, Era: "initial", Keys: map[string]ed25519.PublicKey{"signer": pubKey},
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := publication.EnrollCheckpointStore(dir, trust, 7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := ctl.EnableSigning("signer", key, trust, store); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := ctl.publishedManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const cmKey = "warmor-system/warmor-effective-policy"
	previous := api.configMaps[cmKey]
	puts := api.configMapPUTs
	cr.Metadata.Generation++
	ctl.signing.store = stopAfterReservation{store}
	if _, err := ctl.Reconcile(ctx); !errors.Is(err, errStoppedAfterReservation) {
		t.Fatalf("unexpected result before API write: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := publication.OpenCheckpointStore(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	restarted := New(ctl.kube, ctl.opts)
	if err := restarted.EnableSigning("signer", key, trust, reopened); err != nil {
		t.Fatal(err)
	}
	reserved, err := reopened.InstallTrust(trust)
	if err != nil || reserved.Sequence != 8 || reserved.ID == "" || reserved.ID == before.SignedPublicationID {
		t.Fatalf("reservation was lost across restart: %+v (%v)", reserved, err)
	}
	if _, err := restarted.Reconcile(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("replacement tried to reconcile without its exact reservation: %v", err)
	}
	if _, err := restarted.publishedManifest(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("replacement could solicit receipts for the old publication: %v", err)
	}
	if api.configMapPUTs != puts || api.configMaps[cmKey] != previous {
		t.Fatal("interruption or restart replaced the previous publication")
	}
	if got, err := reopened.InstallTrust(trust); err != nil || got != reserved {
		t.Fatalf("refused restart changed the reservation: %+v (%v)", got, err)
	}
}
