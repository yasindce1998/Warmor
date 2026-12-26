package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yasindce1998/warmor/internal/crypto"
	"github.com/yasindce1998/warmor/internal/wasm"
)

const policyWatchInterval = 2 * time.Second

func hashFileLimited(path string, maxSize int64) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() {
		return zero, fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxSize+1))
	if err != nil {
		return zero, err
	}
	if n > maxSize {
		return zero, fmt.Errorf("%s exceeds maximum size of %d bytes", path, maxSize)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum, nil
}

func policyContentIdentity(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	policySum, err := hashFileLimited(resolved, wasm.MaxPolicySize)
	if err != nil {
		return "", err
	}
	sigSum, err := hashFileLimited(resolved+crypto.PolicySignatureExt, crypto.MaxPolicySignatureFileSize)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		sigSum = sha256.Sum256(nil)
	}
	return fmt.Sprintf("%x/%x", policySum, sigSum), nil
}

// Hash content instead of increasing mtime, and acknowledge only a successful
// activation. Unchanged bytes are retried after failures. Capture the baseline
// synchronously so an immediate write cannot race goroutine initialization.
func watchPolicyActivation(path string, activate func() error, interval time.Duration) func() {
	active, _ := policyContentIdentity(path)
	return watchPolicyActivationFrom(path, active, activate, interval)
}

func watchPolicyActivationFrom(path, active string, activate func() error, interval time.Duration) func() {
	var once sync.Once
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				desired, err := policyContentIdentity(path)
				if err != nil || desired == active {
					continue
				}
				if err := activate(); err != nil {
					log.Printf("Policy activation failed (will retry): %v", err)
					continue
				}
				if after, err := policyContentIdentity(path); err == nil && after == desired {
					active = desired
				}
			}
		}
	}()
	return func() { once.Do(func() { close(stop) }); <-done }
}

// Channel adapters provide notifications only. The daemon uses the direct
// activation callback above to receive real reload acknowledgement.
func startPolicyWatcher(path string, reloadCh chan<- struct{}) func() {
	return watchPolicyFile(path, reloadCh, policyWatchInterval)
}

func watchPolicyFile(path string, reloadCh chan<- struct{}, interval time.Duration) func() {
	return watchPolicyActivation(path, func() error {
		select {
		case reloadCh <- struct{}{}:
		default:
		}
		return nil
	}, interval)
}
