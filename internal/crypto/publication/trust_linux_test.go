package publication

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTrustRevisionRejectsAmbiguousOrUntrustedInput(t *testing.T) {
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{InstallationID: "install", Namespace: "apps", Name: "policy"}
	wire, err := json.Marshal(trustFile{Version: 1, Target: target, Era: "initial", Revision: 1,
		Keys: map[string]ed25519.PublicKey{"signer": key}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(wire)
	r, err := LoadTrustRevision(path, target)
	if err != nil || r.revision != 1 || !bytes.Equal(r.VerificationTrust().Keys["signer"], key) {
		t.Fatalf("load trusted file: %v", err)
	}
	r.VerificationTrust().Keys["signer"][0] ^= 1
	if !bytes.Equal(r.VerificationTrust().Keys["signer"], key) {
		t.Fatal("verification trust mutated installed trust")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate revision", `"revision":1`, `"revision":1,"revision":2`},
		{"case-folded version", `"version":1`, `"Version":1`},
		{"wrong target", `"name":"policy"`, `"name":"other"`},
		{"wrong key length", `"signer":`, `"signer":"AA==","other":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(bytes.Replace(wire, []byte(tc.from), []byte(tc.to), 1))
			if _, err := LoadTrustRevision(path, target); !errors.Is(err, ErrTrust) {
				t.Fatalf("accepted invalid trust file: %v", err)
			}
		})
	}
	write(wire)
	alias := filepath.Join(filepath.Dir(path), "alias.json")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustRevision(alias, target); err == nil {
		t.Fatal("accepted a symlink as the trust file")
	}
}
