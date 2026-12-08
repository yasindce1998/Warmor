package publication

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointSurvivesRestartAndTrustRetirement(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldKey, oldPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey, newPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{InstallationID: "install-1", Namespace: "warmor", Name: "effective"}
	trust := func(revision uint64, keys map[string]ed25519.PublicKey) TrustRevision {
		t.Helper()
		r, err := NewTrustRevision(Trust{Target: target, Era: "initial", Keys: keys}, revision)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	old := trust(1, map[string]ed25519.PublicKey{"old": oldKey})
	overlap := trust(2, map[string]ed25519.PublicKey{"old": oldKey, "new": newKey})
	retired := trust(3, map[string]ed25519.PublicKey{"new": newKey})
	denied := trust(4, map[string]ed25519.PublicKey{})
	conflict := trust(3, map[string]ed25519.PublicKey{"new": oldKey})
	wasm, journal := []byte("artifact"), []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	sign := func(sequence uint64, id string, key ed25519.PrivateKey, epoch string) []byte {
		t.Helper()
		wire, err := Sign(key, Publication{
			Format: Format, Target: target, Era: "initial", Sequence: sequence, KeyID: id, Epoch: strings.Repeat(epoch, 64),
			Revision: "effective:1", ArtifactDigest: digest(wasm), SnapshotDigest: digest(journal), Compiler: "controller",
			ArtifactCompiler: "compiler", ABI: 3, DefaultAction: "allow", Sources: []Source{},
		}, wasm, journal)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	if _, err := OpenCheckpointStore(dir, target); !errors.Is(err, ErrState) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing state: %v", err)
	}
	s, err := EnrollCheckpointStore(dir, old, 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if other, err := OpenCheckpointStore(dir, target); err == nil {
		_ = other.Close()
		t.Fatal("concurrent opener acquired the store")
	}
	floor, err := s.InstallTrust(old)
	if err != nil || floor.Sequence != 10 || floor.ID != "" {
		t.Fatalf("enrolled floor: %+v, %v", floor, err)
	}
	if _, err := s.Recover(old); !errors.Is(err, ErrNoCommit) {
		t.Fatalf("enrollment is not an activation: %v", err)
	}
	verify := func(wire []byte, r TrustRevision, floor Checkpoint) Verified {
		t.Helper()
		v, err := VerifyArtifact(wire, wasm, r.VerificationTrust(), floor)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	firstWire := sign(10, "old", oldPrivate, "1")
	first := verify(firstWire, old, floor)
	if err := s.Commit(first, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecoverReservation(old, nil); !errors.Is(err, ErrNoJournal) {
		t.Fatalf("legacy state unexpectedly carried a journal: %v", err)
	}
	if _, err := s.RecoverReservation(old, append(bytes.Clone(journal), '\n')); !errors.Is(err, ErrContent) {
		t.Fatalf("repair accepted non-exact legacy journal: %v", err)
	}
	if got, err := s.RecoverReservation(old, journal); err != nil || got.Checkpoint() != first.Checkpoint() || !bytes.Equal(got.Journal(), journal) {
		t.Fatalf("repair could not verify legacy reservation: %+v (%v)", got.Checkpoint(), err)
	}
	if err := s.Reserve(first, old); !errors.Is(err, ErrNoJournal) {
		t.Fatalf("artifact-only verification was accepted for a reservation: %v", err)
	}
	floor, err = s.InstallTrust(overlap)
	if err != nil || floor != first.Checkpoint() {
		t.Fatalf("overlap lost floor: %+v, %v", floor, err)
	}
	secondWire := sign(11, "new", newPrivate, "2")
	second := verify(secondWire, overlap, floor)
	if err := s.Commit(second, overlap); err != nil {
		t.Fatal(err)
	}
	conflicting := verify(sign(11, "new", newPrivate, "3"), overlap, floor)
	if err := s.Commit(conflicting, overlap); !errors.Is(err, ErrReplay) {
		t.Fatalf("concurrent same-sequence substitution accepted: %v", err)
	}
	staleSigner := verify(sign(12, "old", oldPrivate, "4"), overlap, floor)
	if _, err := s.InstallTrust(retired); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(staleSigner, retired); !errors.Is(err, ErrTrust) {
		t.Fatalf("retired signer committed a previously verified candidate: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := EnrollCheckpointStore(dir, old, 1); !errors.Is(err, ErrState) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatalf("re-enrollment overwrote live state: %v", err)
	}
	s, err = OpenCheckpointStore(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, r := range []TrustRevision{old, overlap, conflict} {
		if _, err := s.InstallTrust(r); !errors.Is(err, ErrTrust) {
			t.Fatalf("restart accepted old or conflicting trust revision %d: %v", r.revision, err)
		}
	}
	floor, err = s.InstallTrust(retired)
	if err != nil || floor != second.Checkpoint() {
		t.Fatalf("restored floor: %+v, %v", floor, err)
	}
	if v := verify(secondWire, retired, floor); s.Commit(v, retired) != nil {
		t.Fatal("exact committed publication did not reopen idempotently")
	}
	recovered, err := s.Recover(retired)
	if err != nil || recovered.Checkpoint() != second.Checkpoint() || string(recovered.Artifact()) != "artifact" {
		t.Fatalf("exact rotated artifact was not recoverable: %v, %v", recovered.Checkpoint(), err)
	}
	// A greater revision and a known signer are not authority to reset the era.
	nextEra, err := NewTrustRevision(Trust{Target: target, Era: "next", Keys: map[string]ed25519.PublicKey{"new": newKey}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallTrust(nextEra); !errors.Is(err, ErrTrust) {
		t.Fatalf("trust rotation changed the durable era: %v", err)
	}
	if got, err := s.Recover(retired); err != nil || got.Checkpoint() != floor {
		t.Fatalf("rejected era change displaced the accepted floor: %+v (%v)", got.Checkpoint(), err)
	}
	if _, err := s.InstallTrust(denied); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(second, retired); !errors.Is(err, ErrTrust) {
		t.Fatalf("deny-all allowed prior trust to commit: %v", err)
	}
	if _, err := s.Recover(retired); !errors.Is(err, ErrTrust) {
		t.Fatalf("deny-all allowed recovery with an outdated trust mark: %v", err)
	}
	if _, err := s.Recover(denied); !errors.Is(err, ErrSignature) {
		t.Fatalf("deny-all allowed recovery of retired signer: %v", err)
	}
}

func TestCheckpointCommitDurabilityBoundary(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{InstallationID: "install", Namespace: "test", Name: "policy"}
	trust, err := NewTrustRevision(Trust{Target: target, Era: "era", Keys: map[string]ed25519.PublicKey{"key": key}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	s, err := EnrollCheckpointStore(dir, trust, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	floor, err := s.InstallTrust(trust)
	if err != nil {
		t.Fatal(err)
	}
	wasm, journal := []byte("artifact"), []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	wire, err := Sign(private, Publication{
		Format: Format, Target: target, Era: "era", KeyID: "key", Sequence: 2, Epoch: strings.Repeat("1", 64),
		Revision: "effective:1", ArtifactDigest: digest(wasm), SnapshotDigest: digest(journal), Compiler: "controller",
		ArtifactCompiler: "compiler", ABI: 3, DefaultAction: "allow", Sources: []Source{},
	}, wasm, journal)
	if err != nil {
		t.Fatal(err)
	}
	wantJournal := bytes.Clone(journal)
	v, err := Verify(wire, wasm, journal, trust.VerificationTrust(), floor)
	if err != nil {
		t.Fatal(err)
	}
	// A mutable projection/cache buffer is not the persisted candidate.
	clear(wire)
	clear(wasm)
	clear(journal)
	fault := errors.New("injected sync error")
	s.syncFile = func(*os.File) error { return fault }
	if err := s.Reserve(v, trust); !errors.Is(err, fault) || errors.Is(err, ErrIndeterminate) {
		t.Fatalf("file sync error: %v", err)
	}
	if got, err := s.InstallTrust(trust); got != floor || err != nil {
		t.Fatalf("file sync failure advanced floor: %+v, %v", got, err)
	}
	s.syncFile = (*os.File).Sync
	s.syncDir = func() error { return fault }
	if err := s.Reserve(v, trust); !errors.Is(err, ErrIndeterminate) || !errors.Is(err, fault) {
		t.Fatalf("directory sync error: %v", err)
	}
	if _, err := s.InstallTrust(trust); !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("indeterminate store still exposed a floor: %v", err)
	}
	if _, err := s.RecoverReservation(trust, nil); !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("indeterminate store exposed a recovery artifact: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenCheckpointStore(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.InstallTrust(trust); got != v.Checkpoint() || err != nil {
		t.Fatalf("reopen did not recover the visible renamed record: %+v, %v", got, err)
	}
	recovered, err := s.RecoverReservation(trust, nil)
	if err != nil || recovered.Checkpoint() != v.Checkpoint() || string(recovered.Artifact()) != "artifact" || !bytes.Equal(recovered.Journal(), wantJournal) {
		t.Fatalf("reopen did not recover exact candidate bytes: %v, %v", recovered.Checkpoint(), err)
	}
	if _, err := s.RecoverReservation(trust, wantJournal); !errors.Is(err, ErrState) {
		t.Fatalf("repair accepted a journal override for a v2 reservation: %v", err)
	}
	// Even when the local checksum is consistent, the journal must match the
	// signature; it cannot be replaced with another valid JSON serialization.
	corrupt := s.state
	corrupt.Journal = append(bytes.Clone(wantJournal), '\n')
	if err := s.write(corrupt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecoverReservation(trust, nil); !errors.Is(err, ErrContent) {
		t.Fatalf("repair trusted a journal that disagreed with the signed digest: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, checkpointFile), []byte(`{"state":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenCheckpointStore(dir, target); !errors.Is(err, ErrState) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatalf("invalid state accepted: %v", err)
	}
}
