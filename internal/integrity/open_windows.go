//go:build windows

package integrity

import "os"

func openInRootNoBlock(root *os.Root, resolved string) (*os.File, error) {
	return root.Open(resolved)
}
