//go:build !windows

package integrity

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestHashFileInRoot_RejectsExecutableFIFOWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "exec-pipe")
	if err := syscall.Mkfifo(fifo, 0o755); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.Chmod(fifo, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := HashFileInRoot(root, "/exec-pipe")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected FIFO to be rejected as non-regular file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HashFileInRoot blocked on executable FIFO")
	}
}
