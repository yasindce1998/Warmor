//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/policyserver"
)

func TestPrunePolicyRevisions(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"revision-1", "revision-2", "revision-3", "revision-pending", "unrelated-dir"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "revision-file"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("revision-3", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("revision-2", filepath.Join(root, "previous")); err != nil {
		t.Fatal(err)
	}

	removed, err := prunePolicyRevisions(root, filepath.Join(root, "revision-pending"))
	if err != nil {
		t.Fatalf("prunePolicyRevisions failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1 (only revision-1)", removed)
	}
	for _, mustExist := range []string{"revision-2", "revision-3", "revision-pending", "unrelated-dir", "revision-file", "current", "previous"} {
		if _, err := os.Lstat(filepath.Join(root, mustExist)); err != nil {
			t.Fatalf("expected %s to remain: %v", mustExist, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "revision-1")); !os.IsNotExist(err) {
		t.Fatalf("expected revision-1 to be removed, got err=%v", err)
	}
}

func TestPrunePolicyRevisions_UnreadablePointerFailsClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "revision-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A regular file where a symlink pointer is expected makes Readlink fail.
	if err := os.WriteFile(filepath.Join(root, "current"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := prunePolicyRevisions(root)
	if err == nil {
		t.Fatal("expected error for non-symlink current pointer")
	}
	if removed != 0 {
		t.Fatalf("removed = %d, want 0 when failing closed", removed)
	}
	if _, err := os.Stat(filepath.Join(root, "revision-1")); err != nil {
		t.Fatalf("revision-1 deleted despite unreadable pointer: %v", err)
	}
}

func TestUpdateHandler_PrunesAfterSuccessOnly(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.wasm")
	root := policyPath + ".revisions"

	countRevs := func() int {
		t.Helper()
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range entries {
			if e.IsDir() && len(e.Name()) > len("revision-") && e.Name()[:len("revision-")] == "revision-" {
				n++
			}
		}
		return n
	}

	returnPending := false
	handler := policyUpdateHandler(policyPath, nil, func(_ string, commit func() error) error {
		if returnPending {
			return enforcer.ErrActivationPending
		}
		return commit()
	})

	var interrupted string
	for v := 1; v <= 4; v++ {
		a := &policyserver.PolicyAssignment{PolicyID: "p", Version: int64(v), WASMHash: "h"}
		if err := handler(a, []byte{byte(v)}); err != nil {
			t.Fatalf("version %d failed: %v", v, err)
		}
		if v == 1 {
			interrupted = filepath.Join(root, "revision-interrupted")
			if err := os.Mkdir(interrupted, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		want := 3 // current + previous + unrelated interrupted dir
		if v == 1 {
			want = 2 // current + unrelated interrupted dir
		}
		if got := countRevs(); got != want {
			t.Fatalf("after version %d: revision dirs = %d, want %d", v, got, want)
		}
		if _, err := os.Stat(interrupted); err != nil {
			t.Fatalf("unrelated interrupted revision removed after version %d: %v", v, err)
		}
	}

	// While ErrActivationPending, superseded dirs must NOT be pruned until recovery completes.
	returnPending = true
	a5 := &policyserver.PolicyAssignment{PolicyID: "p", Version: 5, WASMHash: "h5"}
	if err := handler(a5, []byte{5}); !errors.Is(err, enforcer.ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	if got := countRevs(); got != 4 {
		t.Fatalf("while pending: revision dirs = %d, want 4 (current + previous + pending + interrupted)", got)
	}

	// Recovery resolves pending commit and removes only the replaced prior previous dir.
	returnPending = false
	if err := handler(a5, []byte{5}); err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	if got := countRevs(); got != 3 {
		t.Fatalf("after recovery: revision dirs = %d, want 3 (current + previous + interrupted)", got)
	}
	if _, err := os.Stat(interrupted); err != nil {
		t.Fatalf("unrelated interrupted revision removed after recovery: %v", err)
	}
}
