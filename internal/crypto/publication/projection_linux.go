package publication

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// ReadProjection pins Kubernetes' ..data directory once. Both files must be
// regular files in that generation; an update that removes the old files may
// cause a retryable read failure but cannot splice two generations together.
// Use only with an explicitly configured, trusted ConfigMap volume root.
func ReadProjection(dir string, trust Trust, floor Checkpoint) (Verified, []byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Verified{}, nil, fmt.Errorf("open publication mount: %w", err)
	}
	defer root.Close()
	generation, err := root.OpenFile("..data", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return Verified{}, nil, fmt.Errorf("pin publication generation: %w", err)
	}
	defer generation.Close()
	return readGeneration(generation, trust, floor)
}

func readGeneration(generation *os.File, trust Trust, floor Checkpoint) (Verified, []byte, error) {
	wire, err := readRegularFileAt(generation, DataKey, MaxEnvelopeBytes)
	if err != nil {
		return Verified{}, nil, fmt.Errorf("read publication envelope: %w", err)
	}
	wasm, err := readRegularFileAt(generation, "policy.wasm", MaxProjectedBytes-len(wire))
	if err != nil {
		return Verified{}, nil, fmt.Errorf("read publication artifact: %w", err)
	}
	verified, err := VerifyArtifact(wire, wasm, trust, floor)
	if err != nil {
		return Verified{}, nil, err
	}
	return verified, verified.Artifact(), nil
}

func readRegularFileAt(dir *os.File, name string, limit int) ([]byte, error) {
	// Only fixed, single-component names are passed by callers. Reject symlinks
	// and open nonblocking so a malformed file cannot hang the reader on a FIFO.
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > int64(limit) {
		return nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, ErrInvalid
	}
	return data, nil
}
