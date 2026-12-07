package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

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
	// The operator marks the existing object and both controllers pin its UID.
	// The contender must verify the identity on each read, including receipts.
	current := api.configMaps[cmKey]
	current.Metadata.Annotations[AnnotationWriter] = "source-writer"
	if _, err := restarted.publishedManifest(ctx); !errors.Is(err, ErrPublicationFence) {
		t.Fatalf("unfenced controller retained authority on a marked ConfigMap: %v", err)
	}
	restarted.opts.PublicationFence = PublicationFence{Writer: "source-writer", UID: current.Metadata.UID}
	reconcile(restarted)
	// A competing update changes the API precondition, even if it only edits
	// metadata. The unpublished reservation is still consumed and fences reuse.
	cr.Metadata.Generation++
	api.afterPolicyList = func() {
		api.rv++
		api.configMaps[cmKey].Metadata.Annotations[AnnotationWriter] = "destination-writer"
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
	if _, err := restarted.Reconcile(ctx); !errors.Is(err, ErrPublicationFence) {
		t.Fatalf("old writer adopted the destination fence after conflict: %v", err)
	}
	if _, err := restarted.publishedManifest(ctx); !errors.Is(err, ErrPublicationFence) {
		t.Fatalf("old writer could still solicit receipts after handover: %v", err)
	}
	destinationOpts := restarted.opts
	destinationOpts.PublicationFence.Writer = "destination-writer"
	destination := New(ctl.kube, destinationOpts)
	if err := destination.EnableSigning("new", newKey, rotated.signing.trust, reopened); err != nil {
		t.Fatal(err)
	}
	if _, err := destination.Reconcile(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("destination did not require repair of the ahead reservation: %v", err)
	}
	current = api.configMaps[cmKey]
	approval := PublicationRepair{ID: floor.ID, UID: current.Metadata.UID, ResourceVersion: current.Metadata.ResourceVersion}
	if _, err := New(ctl.kube, restarted.opts).RepairSignedPublication(ctx, reopened, rotated.signing.trust, approval, nil); !errors.Is(err, ErrPublicationFence) {
		t.Fatalf("old writer repaired under the destination fence: %v", err)
	}
	if got, err := New(ctl.kube, destinationOpts).RepairSignedPublication(ctx, reopened, rotated.signing.trust, approval, nil); err != nil || got != floor {
		t.Fatalf("destination could not restore the exact reservation: %+v (%v)", got, err)
	}
	reconcile(destination)
	read(destination, 11, 1)
	// Reverse the ordering: the current writer commits after the operator
	// inspects the object but before the operator attempts to change the fence.
	path := configMapPath(destinationOpts.ConfigMapNamespace, destinationOpts.ConfigMapName)
	var fenceChange ConfigMap
	if err := ctl.kube.Get(ctx, path, &fenceChange); err != nil {
		t.Fatal(err)
	}
	cr.Metadata.Generation++
	reconcile(destination)
	winner := read(destination, 12, 1)
	fenceChange.Metadata.Annotations[AnnotationWriter] = "successor-writer"
	if err := ctl.kube.Update(ctx, path, &fenceChange, nil); !errors.As(err, &conflict) || conflict.Code != http.StatusConflict {
		t.Fatalf("stale fence change overwrote a committed publication: %v", err)
	}
	if got := read(destination, 12, 1); got.ID() != winner.ID() {
		t.Fatal("the rejected fence change modified the winning publication")
	}
	floor, err = reopened.InstallTrust(rotated.signing.trust)
	if err != nil || floor.Sequence != 12 || floor.ID != winner.SignedPublicationID {
		t.Fatalf("the winning write was not retained in the ledger: %+v (%v)", floor, err)
	}
	api.configMaps[cmKey].Metadata.UID = "replacement-configmap"
	if _, err := destination.publishedManifest(ctx); !errors.Is(err, ErrPublicationFence) {
		t.Fatalf("replacement UID was accepted with copied writer identity: %v", err)
	}
	delete(api.configMaps, cmKey)
	if _, err := destination.Reconcile(ctx); !errors.Is(err, ErrPublicationFence) || api.configMaps[cmKey] != nil {
		t.Fatalf("missing reserved publication was replaced: %v", err)
	}
	if got, err := reopened.InstallTrust(rotated.signing.trust); err != nil || got != floor {
		t.Fatalf("missing ConfigMap advanced the reservation: %+v (%v)", got, err)
	}
}

const exitAfterReservation = 42

// Exit without running defers, after fsync but before the ConfigMap write.
// The replacement must reopen the ledger after the kernel releases its lock.
type exitAfterReservationLedger struct {
	*publication.CheckpointStore
}

func (s exitAfterReservationLedger) Reserve(v publication.Verified, trust publication.TrustRevision) error {
	if err := s.CheckpointStore.Reserve(v, trust); err != nil {
		return err
	}
	os.Exit(exitAfterReservation)
	return nil
}

func TestSignedControllerRestartAfterReservationBeforeWrite(t *testing.T) {
	stubReceiptCompile(t)
	const helper = "WARMOR_TEST_EXIT_AFTER_PUBLICATION_RESERVATION"
	opts := Options{Namespace: "warmor-system", ConfigMapNamespace: "warmor-system", ConfigMapName: "warmor-effective-policy"}
	target := publication.Target{
		InstallationID: "installation-a", Namespace: opts.ConfigMapNamespace,
		Name: opts.ConfigMapName, WatchNamespace: opts.Namespace,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Both test processes use the same fixture key, never a provisioned key.
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	publicKey, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("invalid fixture public key type")
	}
	trust, err := publication.NewTrustRevision(publication.Trust{
		Target: target, Era: "initial", Keys: map[string]ed25519.PublicKey{"signer": publicKey},
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv(helper) == "1" {
		store, err := publication.OpenCheckpointStore(os.Getenv(helper+"_STATE"), target)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		ctl := New(kube.New(&kube.Config{BaseURL: os.Getenv(helper + "_API")}), opts)
		if err := ctl.EnableSigning("signer", key, trust, exitAfterReservationLedger{store}); err != nil {
			t.Fatal(err)
		}
		_, err = ctl.Reconcile(ctx)
		t.Fatalf("reconcile returned before exiting at the reservation boundary: %v", err)
	}
	api := newFakeAPI()
	cr := testCR("alpha", nil)
	api.addCR(cr)
	server := httptest.NewServer(api.handler(t))
	t.Cleanup(server.Close)
	ctl := New(kube.New(&kube.Config{BaseURL: server.URL}), opts)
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
	api.mu.Lock()
	previous := api.configMaps[cmKey]
	puts := api.configMapPUTs
	cr.Metadata.Generation++
	api.mu.Unlock()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignedControllerRestartAfterReservationBeforeWrite$")
	cmd.Env = append(os.Environ(), helper+"=1", helper+"_API="+server.URL, helper+"_STATE="+dir)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != exitAfterReservation {
		t.Fatalf("writer did not exit after reservation: %v\n%s", err, output)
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
	candidate, err := reopened.RecoverReservation(trust, nil)
	if err != nil || candidate.Checkpoint() != reserved || len(candidate.Journal()) == 0 || bytes.Equal(candidate.Journal(), []byte(previous.Data[SnapshotDataKey])) {
		t.Fatalf("the new exact journal was not reserved with the envelope and WASM: %+v (%v)", candidate.Checkpoint(), err)
	}
	if _, err := restarted.Reconcile(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("replacement tried to reconcile without its exact reservation: %v", err)
	}
	if _, err := restarted.publishedManifest(ctx); !errors.Is(err, publication.ErrReplay) {
		t.Fatalf("replacement could solicit receipts for the old publication: %v", err)
	}
	api.mu.Lock()
	written := api.configMapPUTs != puts || api.configMaps[cmKey] != previous
	api.mu.Unlock()
	if written {
		t.Fatal("interruption or restart replaced the previous publication")
	}
	if got, err := reopened.InstallTrust(trust); err != nil || got != reserved {
		t.Fatalf("refused restart changed the reservation: %+v (%v)", got, err)
	}

	// The one-shot repair never has signing credentials or a receipt server.
	repairer := New(ctl.kube, ctl.opts)
	approval := PublicationRepair{ID: reserved.ID, UID: previous.Metadata.UID, ResourceVersion: previous.Metadata.ResourceVersion}
	for name, bad := range map[string]PublicationRepair{
		"wrong ID":         {ID: before.SignedPublicationID, UID: approval.UID, ResourceVersion: approval.ResourceVersion},
		"wrong UID":        {ID: reserved.ID, UID: "recreated", ResourceVersion: approval.ResourceVersion},
		"wrong version":    {ID: reserved.ID, UID: approval.UID, ResourceVersion: "stale"},
		"target exists":    {ID: reserved.ID, Create: true},
		"unapproved write": {ID: reserved.ID},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := repairer.RepairSignedPublication(ctx, reopened, trust, bad, nil); err == nil {
				t.Fatal("repair accepted incorrect approval")
			}
			api.mu.Lock()
			defer api.mu.Unlock()
			if api.configMapPUTs != puts || api.configMaps[cmKey] != previous {
				t.Fatal("refused repair changed the ConfigMap")
			}
		})
	}
	api.mu.Lock()
	api.conflicts = 1
	api.mu.Unlock()
	if _, err := repairer.RepairSignedPublication(ctx, reopened, trust, approval, nil); !errors.As(err, new(*kube.StatusError)) {
		t.Fatalf("repair did not stop on a competing write: %v", err)
	}
	api.mu.Lock()
	if api.configMapPUTs != puts {
		api.mu.Unlock()
		t.Fatal("repair retried after conflict")
	}
	// Simulate an ambiguous response after the API persisted the exact bytes.
	api.configMapReplyError = http.StatusInternalServerError
	api.mu.Unlock()
	if got, err := repairer.RepairSignedPublication(ctx, reopened, trust, approval, nil); err != nil || got != reserved {
		t.Fatalf("exact repair could not confirm the committed write: %+v (%v)", got, err)
	}
	if _, err := repairer.RepairSignedPublication(ctx, reopened, trust, approval, nil); err == nil {
		t.Fatal("old approval was refreshed after the repair changed resourceVersion")
	}
	api.mu.Lock()
	actual := api.configMaps[cmKey]
	api.configMapReplyError = 0
	written = api.configMapPUTs == puts+1 && actual.Metadata.UID == approval.UID &&
		bytes.Equal(actual.BinaryData[PolicyDataKey], candidate.Artifact()) && maps.Equal(actual.Data, map[string]string{
		publication.DataKey: string(candidate.Envelope()), SnapshotDataKey: string(candidate.Journal()),
	})
	api.mu.Unlock()
	if !written {
		t.Fatal("repair did not restore exactly the reserved publication once")
	}
	if _, err := restarted.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if current, err := restarted.publishedManifest(ctx); err != nil || current.SignedPublicationID != reserved.ID || current.PublicationEpoch != candidate.Publication().Epoch {
		t.Fatalf("repaired publication changed ID or epoch: %+v (%v)", current, err)
	}
	api.mu.Lock()
	delete(api.configMaps, cmKey)
	api.mu.Unlock()
	if _, err := repairer.RepairSignedPublication(ctx, reopened, trust, approval, nil); err == nil {
		t.Fatal("update approval allowed a create")
	}
	if got, err := repairer.RepairSignedPublication(ctx, reopened, trust, PublicationRepair{ID: reserved.ID, Create: true}, nil); err != nil || got != reserved {
		t.Fatalf("explicit absent-only repair failed: %+v (%v)", got, err)
	}
	if got, err := reopened.InstallTrust(trust); err != nil || got != reserved {
		t.Fatalf("repair changed the reservation: %+v (%v)", got, err)
	}
}
