//go:build !windows

package integrity

import (
	"os"
	"syscall"
)

func openInRootNoBlock(root *os.Root, resolved string) (*os.File, error) {
	return root.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
