package publication

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	strictjson "sigs.k8s.io/json"
)

const maxTrustBytes = 32 << 10

type trustFile struct {
	Version  int                          `json:"version"`
	Target   Target                       `json:"target"`
	Era      string                       `json:"era"`
	Revision uint64                       `json:"revision"`
	Keys     map[string]ed25519.PublicKey `json:"keys"`
}

// LoadTrustRevision reads public configuration from a regular file in an
// independently managed, trusted directory. Use atomic rename to update the
// file. Do not use a ConfigMap policy projection or a symlink as the trust
// source. The caller supplies the expected target independently and must check
// the local checkpoint before using this trust for verification.
func LoadTrustRevision(path string, expected Target) (TrustRevision, error) {
	parent, err := os.OpenFile(filepath.Dir(path), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return TrustRevision{}, err
	}
	defer parent.Close()
	data, err := readRegularFileAt(parent, filepath.Base(path), maxTrustBytes)
	if err != nil {
		return TrustRevision{}, fmt.Errorf("read controller publication trust: %w", err)
	}
	var file trustFile
	strict, err := strictjson.UnmarshalStrict(data, &file)
	if err != nil || len(strict) != 0 || file.Version != 1 || file.Target != expected {
		return TrustRevision{}, ErrTrust
	}
	return NewTrustRevision(Trust{Target: file.Target, Era: file.Era, Keys: file.Keys}, file.Revision)
}
