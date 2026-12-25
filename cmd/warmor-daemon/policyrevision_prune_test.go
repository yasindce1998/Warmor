//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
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
