package compiler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests reproduce the non-hermetic compiler subprocess: the child used to
// inherit the whole environment and run under a temp-dir working directory, so
// a planted rustc wrapper (env var or parent .cargo/config.toml) executed code
// inside builds of controller-supplied policy input.
func requireWasmToolchain(t *testing.T) {
	t.Helper()
	if !CargoAvailable() {
		if os.Getenv("WARMOR_REQUIRE_CARGO") == "1" {
			t.Fatal("required Rust wasm32 toolchain missing")
		}
		t.Skip("requires Rust wasm32 toolchain")
	}
}

func writePlantedWrapper(t *testing.T, dir, marker string) string {
	t.Helper()
	wrapper := filepath.Join(dir, "planted-rustc-wrapper")
	body := fmt.Sprintf("#!/bin/sh\nprintf planted > %q\nexec \"$@\"\n", marker)
	if err := os.WriteFile(wrapper, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func TestHermeticBuildIgnoresPlantedRustcWrapperEnv(t *testing.T) {
	requireWasmToolchain(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	wrapper := writePlantedWrapper(t, dir, marker)

	t.Setenv("CARGO_BUILD_RUSTC_WRAPPER", wrapper)
	t.Setenv("RUSTC_WRAPPER", wrapper)

	out := filepath.Join(dir, "policy.wasm")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := Build(safetyPolicy(), BuildOptions{Context: ctx, OutputPath: out})
	defer Cleanup(result)
	if err != nil {
		t.Fatalf("build with planted wrappers: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("planted rustc wrapper executed during build")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat marker: %v", err)
	}
	if data, err := os.ReadFile(out); err != nil || len(data) < 4 || string(data[:4]) != "\x00asm" {
		t.Fatalf("build did not produce wasm: %v", err)
	}
}

func TestHermeticBuildIgnoresAncestorCargoConfig(t *testing.T) {
	requireWasmToolchain(t)
	// Build places its private crate below TMPDIR; plant config in that parent.
	parent := t.TempDir()
	t.Setenv("TMPDIR", parent)
	marker := filepath.Join(parent, "marker")
	wrapper := writePlantedWrapper(t, parent, marker)
	configDir := filepath.Join(parent, ".cargo")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := "[build]\nrustc-wrapper = \"" + filepath.ToSlash(wrapper) + "\"\n"
	if err := os.WriteFile(filepath.Join(configDir, "config.toml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "policy.wasm")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := Build(safetyPolicy(), BuildOptions{Context: ctx, OutputPath: out})
	defer Cleanup(result)
	if err != nil {
		t.Fatalf("build with planted parent cargo config: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("rustc-wrapper from parent .cargo/config.toml executed during build")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat marker: %v", err)
	}
	if data, err := os.ReadFile(out); err != nil || len(data) < 4 || string(data[:4]) != "\x00asm" {
		t.Fatalf("build did not produce wasm: %v", err)
	}
}

// TestHermeticBuildCompilerReceivesAllowlistedEnv observes the real subprocess:
// a PATH-local rustc records its environment, then delegates to the real
// toolchain. It proves the allowlist is actually applied to the child, not
// just unit-tested in isolation.
func TestHermeticBuildCompilerReceivesAllowlistedEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("observing rustc shim is a POSIX shell script")
	}
	requireWasmToolchain(t)
	realRustc, err := exec.LookPath("rustc")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "child-env")
	script := fmt.Sprintf("#!/bin/sh\nenv > %q\nexec %q \"$@\"\n", logFile, realRustc)
	if err := os.WriteFile(filepath.Join(bin, "rustc"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("RUSTFLAGS", "-C debug-assertions=yes")
	t.Setenv("CARGO_ENCODED_RUSTFLAGS", "--cfg=planted")

	out := filepath.Join(dir, "policy.wasm")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := Build(safetyPolicy(), BuildOptions{Context: ctx, OutputPath: out})
	defer Cleanup(result)
	if err != nil {
		t.Fatalf("build with observing rustc: %v", err)
	}
	recorded, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("compiler never received the allowlisted environment: %v", err)
	}
	keys := make(map[string]bool)
	for _, line := range strings.Split(string(recorded), "\n") {
		key, _, _ := strings.Cut(line, "=")
		keys[key] = true
	}
	for _, key := range []string{"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP"} {
		if keys[key] {
			t.Fatalf("child compiler saw %q from parent environment", key)
		}
	}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME"} {
		if !keys[key] {
			t.Fatalf("child compiler did not see required %q", key)
		}
	}
}

func TestHermeticBuildEnvStripsRedirections(t *testing.T) {
	dir := t.TempDir()
	env := hermeticBuildEnv(context.Background(), dir)
	seen := make(map[string]bool, len(env))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if seen[key] {
			t.Fatalf("duplicate env key %q", key)
		}
		seen[key] = true
	}
	for _, key := range []string{
		"RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
		"CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTC_BOOTSTRAP",
		"LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
	} {
		if seen[key] {
			t.Fatalf("dangerous env key %q survived hermetic allowlist", key)
		}
	}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME"} {
		if !seen[key] {
			t.Fatalf("required env key %q missing from hermetic allowlist", key)
		}
	}
}

func TestBuildCancelsToolchain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("toolchain fixtures are POSIX shell scripts")
	}
	for _, phase := range []string{"rustc-version", "rustup", "rustc-compile"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			ready := filepath.Join(dir, "ready")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("RUSTUP_TOOLCHAIN", "")
			t.Setenv("WARMOR_COMPILER_TEST_HELPER", "")
			t.Setenv("WARMOR_PROBE_READY", ready)
			t.Setenv("WARMOR_BLOCK_PROBE", phase)
			for name, body := range map[string]string{
				"cargo": "exit 2\n",
				"rustc": `if test "$1" != --version; then
  : > "${0%/*}/ready"
  exec /bin/sleep 60
fi
if test "$WARMOR_BLOCK_PROBE" = rustc-version; then
  : > "$WARMOR_PROBE_READY"
  exec /bin/sleep 60
fi
echo 'rustc 1.0.0 (test fixture)'
`,
				"rustup": `case "$1" in
  target) echo wasm32-unknown-unknown ;;
  show)
    if test "$WARMOR_BLOCK_PROBE" = rustup; then
      : > "$WARMOR_PROBE_READY"
      exec /bin/sleep 60
    fi
    echo fixture-toolchain ;;
  *) exit 2 ;;
esac
`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(dir, "policy.wasm")
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			var buildErr error
			go func() {
				defer close(done)
				result, err := Build(safetyPolicy(), BuildOptions{Context: ctx, OutputPath: out})
				Cleanup(result)
				buildErr = err
			}()
			defer func() { cancel(); <-done }()
			deadline := time.After(5 * time.Second)
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				select {
				case <-tick.C:
				case <-done:
					t.Fatalf("build stopped before %s started: %v", phase, buildErr)
				case <-deadline:
					t.Fatalf("%s did not start", phase)
				}
			}
			cancel()
			select {
			case <-done:
				if !errors.Is(buildErr, context.Canceled) {
					t.Fatalf("build returned %v after cancellation", buildErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not stop on caller cancellation", phase)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("canceled build published an artifact: %v", err)
			}
		})
	}
}
