package publication

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProjectionPinsGeneration(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	snapshot := []byte(`{"version":1,"watchNamespace":"","sources":null}`)
	target := Target{InstallationID: "lab-install", Namespace: "warmor", Name: "policy"}
	trust := Trust{Target: target, Era: "initial", Keys: map[string]ed25519.PublicKey{"controller": public}}
	floor := Checkpoint{Target: target, Era: trust.Era, Sequence: 1}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	makeGeneration := func(name string, sequence uint64, artifact string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		wasm := []byte(artifact)
		wire, err := Sign(private, Publication{
			Format: Format, Target: target, Era: trust.Era, Sequence: sequence, KeyID: "controller", Epoch: digest(wasm),
			Revision: "default:1", ArtifactDigest: digest(wasm), SnapshotDigest: digest(snapshot),
			Compiler: "controller", ArtifactCompiler: "compiler", ABI: 3, DefaultAction: "allow", Sources: []Source{},
		}, wasm, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(name, DataKey), wire)
		write(filepath.Join(name, "policy.wasm"), wasm)
	}
	swap := func(target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, "..data_tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	makeGeneration("..first", 1, "first")
	makeGeneration("..second", 2, "second")
	swap("..first")
	pinned, err := os.Open(filepath.Join(dir, "..data"))
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	swap("..second")
	old, oldWasm, err := readGeneration(pinned, trust, floor)
	if err != nil || old.Checkpoint().Sequence != 1 || string(oldWasm) != "first" {
		t.Fatalf("pinned projection: %v, %q, %v", old.Checkpoint(), oldWasm, err)
	}
	current, wasm, err := ReadProjection(dir, trust, old.Checkpoint())
	if err != nil || current.Checkpoint().Sequence != 2 || string(wasm) != "second" {
		t.Fatalf("new projection: %v, %q, %v", current.Checkpoint(), wasm, err)
	}
	if err := os.Remove(filepath.Join(dir, "..first", "policy.wasm")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := readGeneration(pinned, trust, floor); !errors.Is(err, os.ErrNotExist) || data != nil {
		t.Fatalf("removed generation read from the new projection: %q, %v", data, err)
	}
	if err := os.Symlink("../..second/policy.wasm", filepath.Join(dir, "..first", "policy.wasm")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := readGeneration(pinned, trust, floor); err == nil || data != nil {
		t.Fatalf("generation symlink accepted: %q, %v", data, err)
	}
	write("..second/policy.wasm", []byte(strings.Repeat("a", MaxProjectedBytes)))
	if _, data, err := ReadProjection(dir, trust, floor); !errors.Is(err, ErrInvalid) || data != nil {
		t.Fatalf("oversized projection accepted: %v", err)
	}
	second := filepath.Join(dir, "..second", "policy.wasm")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(second, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, data, err := ReadProjection(dir, trust, floor); !errors.Is(err, ErrInvalid) || data != nil {
		t.Fatalf("non-regular projection accepted: %v", err)
	}
}
