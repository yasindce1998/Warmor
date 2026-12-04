package publication

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestExactPublication(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	wasm := []byte("artifact")
	snapshot := []byte(`{"version":1,"watchNamespace":"apps","sources":[{"namespace":"apps","name":"alpha","uid":"uid-1","generation":2,"spec":{}}]}`)
	target := Target{InstallationID: "install-1", Namespace: "warmor", Name: "effective", WatchNamespace: "apps"}
	p := Publication{
		Format: Format, Target: target, Era: "era-1", Sequence: 17, KeyID: "old", Epoch: strings.Repeat("1", 64),
		Revision: "effective:1", ArtifactDigest: digest(wasm), SnapshotDigest: digest(snapshot),
		Compiler: "controller/v2", ArtifactCompiler: "compiler/v2", ABI: 1, DefaultAction: "allow", Posture: Posture{Audit: true},
		Sources: []Source{{Namespace: "apps", Name: "alpha", UID: "uid-1", Generation: 2}},
	}
	trust := Trust{Target: target, Era: p.Era, Keys: map[string]ed25519.PublicKey{"old": public, "new": newPublic}}
	floor := Checkpoint{Target: target, Era: p.Era, Sequence: p.Sequence}
	sign := func(t *testing.T, key ed25519.PrivateKey, p Publication) []byte {
		t.Helper()
		wire, err := Sign(key, p, wasm, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wire := sign(t, private, p)
	first, err := Verify(wire, wasm, snapshot, trust, floor)
	if err != nil {
		t.Fatal(err)
	}
	committed := first.Checkpoint()
	if committed.Target != target || committed.Era != p.Era || committed.Sequence != p.Sequence || committed.ID != digest(wire) {
		t.Fatalf("unexpected checkpoint: %+v", committed)
	}
	first.Publication().Sources[0].Generation++
	if first.Publication().Sources[0].Generation != 2 {
		t.Fatal("verified source slice was mutable")
	}
	first.Artifact()[0] ^= 1
	if !bytes.Equal(first.Artifact(), wasm) {
		t.Fatal("verified artifact was mutable")
	}
	if _, err := Verify(wire, wasm, snapshot, trust, committed); err != nil {
		t.Fatalf("exact replay at committed sequence should be idempotent: %v", err)
	}
	projected, err := VerifyArtifact(wire, wasm, trust, committed)
	if err != nil || projected.Checkpoint() != committed {
		t.Fatalf("projection without source journal: %+v, %v", projected.Checkpoint(), err)
	}
	if _, err := Verify(wire, wasm, nil, trust, committed); !errors.Is(err, ErrContent) {
		t.Fatalf("controller verification accepted a missing journal: %v", err)
	}

	for _, tc := range []struct {
		name                 string
		wire, wasm, snapshot []byte
		want                 error
	}{
		{"unsigned", nil, wasm, snapshot, ErrInvalid},
		{"whitespace", append(bytes.Clone(wire), '\n'), wasm, snapshot, ErrInvalid},
		{"duplicate", bytes.Replace(wire, []byte(`"format":1`), []byte(`"format":1,"format":1`), 1), wasm, snapshot, ErrInvalid},
		{"unknown", bytes.Replace(wire, []byte(`"format":1`), []byte(`"format":1,"unknown":1`), 1), wasm, snapshot, ErrInvalid},
		{"missing", bytes.Replace(wire, []byte(`,"learning":false`), nil, 1), wasm, snapshot, ErrInvalid},
		{"metadata", bytes.Replace(wire, []byte(`"audit":true`), []byte(`"audit":false`), 1), wasm, snapshot, ErrSignature},
		{"wasm", wire, []byte("different bytes"), snapshot, ErrContent},
		{"snapshot", wire, wasm, []byte("different bytes"), ErrContent},
		{"oversized", wire, make([]byte, MaxProjectedBytes), snapshot, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(tc.wire, tc.wasm, tc.snapshot, trust, committed); !errors.Is(err, tc.want) {
				t.Fatalf("Verify: got %v; want %v", err, tc.want)
			}
		})
	}
	var envelope Envelope
	if err := json.Unmarshal(wire, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature = ed25519.Sign(private, wasm)
	detached, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(detached, wasm, snapshot, trust, committed); !errors.Is(err, ErrSignature) {
		t.Fatalf("detached WASM signature accepted: %v", err)
	}
	// Reusing a key ID with another trusted public key must not let a newly
	// signed envelope reopen at the already committed sequence.
	replacedKey := Trust{Target: target, Era: p.Era, Keys: map[string]ed25519.PublicKey{"old": newPublic}}
	if _, err := Verify(sign(t, newPrivate, p), wasm, snapshot, replacedKey, committed); !errors.Is(err, ErrReplay) {
		t.Fatalf("resigning the same payload at the committed sequence: %v", err)
	}

	for _, tc := range []struct {
		name string
		edit func(*Publication)
		want error
	}{
		{"cross-installation", func(p *Publication) { p.Target.InstallationID = "install-2" }, ErrTarget},
		{"other-era", func(p *Publication) { p.Era = "era-2" }, ErrTarget},
		{"lower-sequence", func(p *Publication) { p.Sequence-- }, ErrReplay},
		{"same-sequence-different-epoch", func(p *Publication) { p.Epoch = strings.Repeat("2", 64) }, ErrReplay},
		{"same-sequence-different-key", func(p *Publication) { p.KeyID = "new" }, ErrReplay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := p
			tc.edit(&changed)
			key := private
			if changed.KeyID == "new" {
				key = newPrivate
			}
			if _, err := Verify(sign(t, key, changed), wasm, snapshot, trust, committed); !errors.Is(err, tc.want) {
				t.Fatalf("Verify: got %v; want %v", err, tc.want)
			}
		})
	}
	otherScope := trust
	otherScope.Target.WatchNamespace = ""
	if _, err := Verify(wire, wasm, snapshot, otherScope, committed); !errors.Is(err, ErrTarget) {
		t.Fatalf("namespace-scoped publication accepted by a cluster-wide reader: %v", err)
	}

	rotated := p
	rotated.Sequence++
	rotated.KeyID = "new"
	rotated.Epoch = strings.Repeat("2", 64)
	next, err := Verify(sign(t, newPrivate, rotated), wasm, snapshot, trust, committed)
	if err != nil || next.Checkpoint().Sequence != rotated.Sequence {
		t.Fatalf("rotation at the next sequence: %+v, %v", next, err)
	}
	delete(trust.Keys, "old")
	if _, err := Verify(wire, wasm, snapshot, trust, floor); !errors.Is(err, ErrSignature) {
		t.Fatalf("retired key accepted: %v", err)
	}
	floor.Sequence = 0
	if _, err := Verify(sign(t, newPrivate, rotated), wasm, snapshot, trust, floor); !errors.Is(err, ErrReplay) {
		t.Fatalf("missing enrollment minimum accepted: %v", err)
	}

	wrongJournal := bytes.Replace(snapshot, []byte(`"generation":2`), []byte(`"generation":3`), 1)
	p.SnapshotDigest = digest(wrongJournal)
	if _, err := Sign(private, p, wasm, wrongJournal); !errors.Is(err, ErrContent) {
		t.Fatalf("signed inconsistent journal summary: %v", err)
	}
	p.Sources = nil
	if _, err := Sign(private, p, wasm, wrongJournal); !errors.Is(err, ErrInvalid) {
		t.Fatalf("implicit default source set accepted: %v", err)
	}
	defaultJournal := []byte(`{"version":1,"watchNamespace":"apps","sources":null}`)
	p.Revision = "default:1"
	p.SnapshotDigest = digest(defaultJournal)
	p.Sources = []Source{}
	if _, err := Sign(private, p, wasm, defaultJournal); err != nil {
		t.Fatalf("explicit empty source set refused for the baked default: %v", err)
	}
}
