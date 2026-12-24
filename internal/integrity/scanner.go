package integrity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Database is the integrity allowlist mapping paths to known-good hashes.
type Database struct {
	Version  int                    `json:"version"`
	RootFS   string                 `json:"rootfs"`
	Binaries map[string]*BinaryHash `json:"binaries"`
}

// standardExecDirs are the conventional binary directories ScanRootFS
// covers. Images that ship executables elsewhere (/app, /opt, /usr/libexec)
// need ScanRootFSAll, or enforce mode will refuse them.
var standardExecDirs = []string{"bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"}

// pseudoFSDirs hold kernel-provided filesystems in a live root, never image
// content; ScanRootFSAll skips them.
var pseudoFSDirs = map[string]bool{"proc": true, "sys": true, "dev": true}

// ScanRootFS hashes the executables in the standard binary directories of
// rootfs and builds an integrity database.
func ScanRootFS(rootfs string) (*Database, error) {
	return scanRootFS(rootfs, standardExecDirs)
}

// ScanRootFSAll hashes every executable regular file in rootfs (except under
// proc, sys and dev). Use it for images whose binaries live outside the
// standard directories.
func ScanRootFSAll(rootfs string) (*Database, error) {
	return scanRootFS(rootfs, []string{"."})
}

func scanRootFS(rootfs string, execDirs []string) (*Database, error) {
	db := &Database{
		Version:  1,
		RootFS:   rootfs,
		Binaries: make(map[string]*BinaryHash),
	}

	root, err := os.OpenRoot(rootfs)
	if err != nil {
		return nil, fmt.Errorf("open rootfs %s: %w", rootfs, err)
	}
	defer root.Close()

	for _, dir := range execDirs {
		// Resolve every directory alias inside the image root, preserving the
		// logical path as the database key (e.g. both /bin/tool and
		// /usr/bin/tool on merged-/usr images where /bin -> usr/bin).
		scanRootDir(root, dir, db, nil)
	}

	return db, nil
}

// scanRootDir walks one logical directory path inside root, following
// directory symlinks only when they stay inside root. ancestors holds the
// resolved identities of the current directory chain so a symlink cycle is
// skipped instead of recursed into forever. Errors on individual entries are
// treated as unreadable and skipped, matching the previous best-effort walk.
func scanRootDir(root *os.Root, relDir string, db *Database, ancestors []os.FileInfo) {
	slashRel := filepath.ToSlash(relDir)
	if pseudoFSDirs[slashRel] {
		return
	}
	resolved, err := resolveInRoot(root, relDir)
	if err != nil {
		return
	}
	info, err := root.Stat(resolved)
	if err != nil || !info.IsDir() {
		return
	}
	for _, ancestor := range ancestors {
		if os.SameFile(ancestor, info) {
			return
		}
	}
	ancestors = append(ancestors, info)

	f, err := root.Open(resolved)
	if err != nil {
		return
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		rel := filepath.Join(relDir, entry.Name())
		if relDir == "." {
			rel = entry.Name()
		}
		if pseudoFSDirs[filepath.ToSlash(rel)] {
			continue
		}
		entryPath := filepath.Join(resolved, entry.Name())
		linfo, err := root.Lstat(entryPath)
		if err != nil {
			continue
		}
		if linfo.IsDir() {
			scanRootDir(root, rel, db, ancestors)
			continue
		}
		key := "/" + filepath.ToSlash(rel)
		if linfo.Mode()&os.ModeSymlink != 0 {
			resolved, err := resolveInRoot(root, rel)
			if err != nil {
				continue
			}
			target, err := root.Stat(resolved)
			if err != nil {
				continue
			}
			if target.IsDir() {
				scanRootDir(root, rel, db, ancestors)
				continue
			}
			// Preserve the existing behavior for file symlinks: a link to a
			// regular file is recorded under its logical alias and resolved
			// inside root by hashInRoot.
			if !target.Mode().IsRegular() {
				continue
			}
			hash, err := hashInRoot(root, key)
			if err != nil {
				continue
			}
			db.Binaries[key] = hash
			continue
		}
		if !linfo.Mode().IsRegular() || !isExecutable(linfo, runtime.GOOS) {
			continue
		}

		// Hash through the rootfs so symlinks such as /bin/sh -> /bin/busybox
		// resolve inside the container image rather than on the host.
		hash, err := hashInRoot(root, key)
		if err != nil {
			continue
		}
		db.Binaries[key] = hash
	}
}

// ScanPaths scans specific file paths and builds an integrity database.
func ScanPaths(paths []string) (*Database, error) {
	db := &Database{
		Version:  1,
		Binaries: make(map[string]*BinaryHash),
	}

	for _, path := range paths {
		hash, err := HashFile(path)
		if err != nil {
			continue
		}
		db.Binaries[path] = hash
	}
	return db, nil
}

// LoadDatabase reads a JSON integrity database from file.
func LoadDatabase(path string) (*Database, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read database: %w", err)
	}
	var db Database
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("parse database: %w", err)
	}
	return &db, nil
}

// Save writes the database to a JSON file.
func (db *Database) Save(path string) error {
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal database: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

// Verify checks a binary path against the database. Returns true if the hash matches.
func (db *Database) Verify(path string) (bool, error) {
	expected, ok := db.Binaries[path]
	if !ok {
		return false, nil
	}

	actual, err := HashFile(path)
	if err != nil {
		return false, err
	}

	return actual.SHA256 == expected.SHA256, nil
}

// VerifyInRoot is like Verify but treats path as relative to rootfs, as the
// keys produced by ScanRootFS are. Symlinks are resolved inside rootfs and
// never escape it (see HashFileInRoot).
func (db *Database) VerifyInRoot(rootfs, path string) (bool, error) {
	expected, ok := db.Binaries[path]
	if !ok {
		return false, nil
	}

	actual, err := HashFileInRoot(rootfs, path)
	if err != nil {
		return false, err
	}

	return actual.SHA256 == expected.SHA256, nil
}

// LookupFastHash finds an entry by its fast hash and returns the expected SHA-256.
func (db *Database) LookupFastHash(pathHash uint32) *BinaryHash {
	for path, entry := range db.Binaries {
		if FastHashPath(path) == pathHash {
			return entry
		}
	}
	return nil
}

// isExecutable reports whether a scanned file should be treated as an
// executable on goos. On Unix the execute bits are authoritative.
func isExecutable(info os.FileInfo, goos string) bool {
	if info.Mode()&0111 != 0 {
		return true
	}
	if goos != "windows" {
		return false
	}
	name := strings.ToLower(info.Name())
	if strings.HasSuffix(name, ".exe") || strings.HasSuffix(name, ".sh") {
		return true
	}
	// On Windows, execute bits aren't set. Treat extensionless files as executable
	// (matching Linux binary convention).
	if !strings.Contains(name, ".") {
		return true
	}
	return false
}
