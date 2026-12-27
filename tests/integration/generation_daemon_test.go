//go:build linux && integration

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/policyserver"
	"github.com/yasindce1998/warmor/internal/streaming"
	"github.com/yasindce1998/warmor/internal/wasm"
	"github.com/yasindce1998/warmor/pkg/api"
	"golang.org/x/sys/unix"
)

// Preparation is host-safe: compile actual policies, never start a daemon or
// attach hooks. The guest receives these exact hashed modules and executables.
func TestPrepareGenerationDaemonArtifacts(t *testing.T) {
	if os.Getenv("WARMOR_OUTCOME_PREPARE") != "1" {
		t.Skip("explicit runner preparation only")
	}
	dir := artifactDir(t)
	if !compiler.CargoAvailable() {
		t.Fatal("generation daemon gate requires real Cargo/wasm32 compilation")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Keep this list in sync with newFixture in outcomes_test.go: the daemon
	// outcome tests copy the whole set into the guest, so preparation must
	// create every helper executable, including the rejection probes added for
	// compile-heavy, init-loop and signed-malformed candidates.
	for _, name := range []string{"allowed", "first-denied", "reload-denied", "rule-audit", "global-audit", "file-victim", "compile-heavy-denied", "init-loop-denied", "signed-malformed-denied"} {
		copyExecutable(t, self, filepath.Join(dir, name))
	}
	for _, version := range []string{"A", "B"} {
		allowedMode, changedMode := "    mode: audit\n", ""
		if version == "B" {
			allowedMode, changedMode = "", "    mode: audit\n"
		}
		source := fmt.Sprintf(`name: generation-daemon-%s
version: 1
default_action: deny
rules:
  - name: old-allowed-new-denied
    event: process
    conditions:
      all:
        - path: {eq: %q}
    action: deny
%s  - name: persistent-audit-probe
    event: process
    conditions:
      all:
        - path: {eq: %q}
    action: deny
    mode: audit
  - name: old-denied-new-allowed
    event: process
    conditions:
      all:
        - path: {eq: %q}
    action: deny
%s  - name: allow-fixture-file-io
    event: file
    conditions:
      all:
        - path: {glob: "**"}
    action: allow
`, version, filepath.Join(guestFixtureDir, "allowed"), allowedMode,
			filepath.Join(guestFixtureDir, "rule-audit"), filepath.Join(guestFixtureDir, "reload-denied"), changedMode)
		mustWrite(t, filepath.Join(dir, "generation-"+version+".yaml"), []byte(source), 0644)
		policy, err := compiler.Parse([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		built, err := compiler.Build(policy, compiler.BuildOptions{OutputPath: filepath.Join(dir, "generation-"+version+".wasm")})
		if err != nil {
			t.Fatal(err)
		}
		compiler.Cleanup(built)
		rt, err := wasm.NewRuntime(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.LoadPolicy(context.Background(), filepath.Join(dir, "generation-"+version+".wasm")); err != nil {
			_ = rt.Close(context.Background())
			t.Fatal(err)
		}
		pool, err := wasm.NewPool(context.Background(), rt, 1)
		if err != nil {
			_ = rt.Close(context.Background())
			t.Fatal(err)
		}
		eval := wasm.NewPolicyEvaluator(pool, "generation-prepare")
		if !eval.StaticRulesProcess().Eligible || !eval.StaticRulesNetwork().Eligible {
			t.Fatal("compiled opposing policies must have complete exec AND connect domains")
		}
		want := api.ActionDeny
		result, err := eval.Evaluate(context.Background(), &api.Event{Filename: filepath.Join(guestFixtureDir, "allowed")})
		if err != nil || result.Action != want || result.Audit != (version == "A") {
			t.Fatalf("compiled %s policy is not opposing: %+v %v", version, result, err)
		}
		auditResult, err := eval.Evaluate(context.Background(), &api.Event{Filename: filepath.Join(guestFixtureDir, "rule-audit")})
		wantAction, wantAudit := api.ActionDeny, true
		if err != nil || auditResult.Action != wantAction || auditResult.Audit != wantAudit {
			t.Fatalf("compiled audit probe lost semantics: %+v %v", auditResult, err)
		}
		if err := eval.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := rt.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(dir, "invalid-generation.wasm"), []byte("compiler-rejected invalid WASM candidate"), 0644)
}

type generationControl struct {
	HoldID       uint64
	HoldPath     string
	FailDurable  bool
	FailDrain    bool
	FailActivate bool
}

func atomicFixtureWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	mustWrite(t, path+".next", data, 0644)
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
}

func controlGeneration(t *testing.T, dir string, c generationControl) {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	atomicFixtureWrite(t, filepath.Join(dir, "control.json"), data)
}

func generationStatus(t *testing.T, dir, stage string, id uint64) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%s generation %d", stage, id), func() bool {
		_, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%s-%d.json", stage, id)))
		return err == nil
	})
}

func generationMonotonicNow() (int64, error) {
	var stamp unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &stamp)
	return stamp.Nano(), err
}

func generationPhaseTime(dir, stage string, id uint64) (int64, error) {
	data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%s-%d.json", stage, id)))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var phase struct {
		Stage       string
		Generation  uint64
		Attempt     int
		MonotonicNS int64
	}
	if err := json.Unmarshal(data, &phase); err != nil {
		return 0, err
	}
	if phase.Stage != stage || phase.Generation != id || phase.Attempt != 1 || phase.MonotonicNS <= 0 {
		return 0, fmt.Errorf("invalid atomic %s-%d phase: %s", stage, id, data)
	}
	return phase.MonotonicNS, nil
}

func readGenerationEvidence(t *testing.T, dir string) []daemonGenerationEvidence {
	t.Helper()
	if data, err := os.ReadFile(filepath.Join(dir, "instrumentation-error.txt")); err == nil {
		t.Fatalf("profile evidence failed: %s", data)
	}
	data, err := os.ReadFile(filepath.Join(dir, "evidence.ndjson"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []daemonGenerationEvidence
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		var e daemonGenerationEvidence
		if json.Unmarshal(line, &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func requireGenerationEvidence(t *testing.T, dir string, match func(daemonGenerationEvidence) bool) {
	t.Helper()
	waitFor(t, "captured generation/verdict/scope evidence", func() bool {
		for _, e := range readGenerationEvidence(t, dir) {
			if match(e) {
				return true
			}
		}
		return false
	})
}

func requireGenerationDaemonVM(t *testing.T) {
	t.Helper()
	if os.Getenv("WARMOR_GENERATION_DAEMON_VM") != "1" || os.Getenv("WARMOR_OUTCOME_VM") != "1" {
		t.Fatal("generation daemon gate must be explicitly run in disposable vimto; no skip")
	}
	requireOutcomeVM(t) // actual init, private ports, uid, LSM before any fixture
	version, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	minor := os.Getenv("WARMOR_EXPECT_KERNEL_MINOR")
	if (minor != "6.1" && minor != "6.18") || !strings.HasPrefix(string(version), minor+".") {
		t.Fatalf("wrong kernel: got=%q expected=%q", version, minor)
	}
	verifyPreparedHashes(t)
}

func generationControlDir(t *testing.T, name string) string {
	t.Helper()
	dir := "/var/tmp/warmor-generation-" + name
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	controlGeneration(t, dir, generationControl{})
	t.Cleanup(func() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Error(err)
			return
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Error(err)
				continue
			}
			mustWrite(t, filepath.Join(artifactDir(t), name+"-"+entry.Name()), data, 0644)
		}
	})
	return dir
}

func heldGenerationHelper(t *testing.T, f *outcomeFixture, binary, marker string) (int, func()) {
	t.Helper()
	cmd := f.helper(t, binary, marker, "", 0)
	cmd.Env = append(cmd.Env, "WARMOR_OUTCOME_HOLD=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_, _ = input.Write([]byte{'x'})
			_ = input.Close()
			if err := waitCommand(cmd, outcomeTimeout); err != nil {
				t.Errorf("held helper did not survive old/new routing: %v stderr=%s", err, &stderr)
			}
		})
	}
	t.Cleanup(release)
	waitReady(t, output)
	f.checkMarker(t, marker, true)
	return cmd.Process.Pid, release
}

func checkGenerationVerdicts(t *testing.T, dir string, scoped uint64) {
	t.Helper()
	for _, e := range readGenerationEvidence(t, dir) {
		if err := validateGenerationDaemonEvidence(e, scoped); err != nil {
			t.Fatalf("%v: %+v", err, e)
		}
	}
}

func continuousGenerationDeny(t *testing.T, f *outcomeFixture) func() {
	t.Helper()
	return continuousDenyOf(t, f, "global-audit", "generation-never-allowed")
}

// continuousDenyOf attempts one binary repeatedly and requires every attempt
// to fail with EPERM. Choosing a binary whose verdict differs between the
// current and the rejected candidate turns this into a no-gap oracle: if a
// failed publication ever went live, the very first allowed run is reported.
func continuousDenyOf(t *testing.T, f *outcomeFixture, binary, markerPrefix string) func() {
	t.Helper()
	stop, done := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	var failure string // published by done
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			cmd := f.helper(t, binary, fmt.Sprintf("%s-%d", markerPrefix, i), "", 0)
			err := cmd.Start()
			if err == nil {
				_ = waitCommand(cmd, outcomeTimeout)
				failure = binary + " executed: generation gap allowed an excluded operation"
				return
			}
			if !isEPERM(err) {
				failure = fmt.Sprintf("deny anchor got non-EPERM: %v", err)
				return
			}
			attempts.Add(1)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var once sync.Once
	finish := func() {
		once.Do(func() {
			close(stop)
			<-done
			if failure != "" {
				t.Error(failure)
			}
			if attempts.Load() < 2 {
				t.Error("concurrent deny loop did not exercise the fault window")
			}
		})
	}
	t.Cleanup(finish)
	waitFor(t, "first concurrent invariant denial", func() bool {
		select {
		case <-done:
			t.Fatal(failure)
		default:
		}
		return attempts.Load() > 0
	})
	return finish
}

// Control-artifact installation rejects the same real compiler-invalid module
// tested below. It is not a privileged operation and is safe to run on the host.
func TestGenerationDaemonBadCandidateCompilerOracle(t *testing.T) {
	if _, err := compiler.Parse([]byte("name: broken\nversion: 1\ndefault_action: maybe\nrules: []\n")); err == nil {
		t.Fatal("malformed compiler update accepted")
	}
	rt, err := wasm.NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rt.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	if err := rt.LoadPolicyBytes(context.Background(), []byte("compiler-rejected invalid WASM candidate")); err == nil {
		t.Fatal("invalid artifact accepted")
	}
}

func TestDaemonGenerationOutcomes(t *testing.T) {
	requireGenerationDaemonVM(t)
	t.Cleanup(func() {
		if !t.Failed() {
			mustWrite(t, filepath.Join(artifactDir(t), "generation-daemon-success.txt"), []byte("whole-daemon generation outcomes passed in vimto\n"), 0644)
		}
	}) // registered before fixture cleanup: success only after cleanup also passes
	f := newFixture(t)
	info, err := os.Stat(f.cgroup)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cgroup inode unavailable")
	}
	scope := stat.Ino
	// Sibling outside the configured cgroup must stay unaffected by either map.
	outside := filepath.Join(f.cgroup + "-outside")
	if err := os.Mkdir(outside, 0755); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(outside)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = fd.Close()
		if err := os.Remove(outside); err != nil {
			t.Error(err)
		}
	})
	other := *f
	other.fd = fd
	other.runAllowed(t, "first-denied", "outside-baseline", 0)
	f.runAllowed(t, "allowed", "generation-baseline-A", 0)
	f.runAllowed(t, "reload-denied", "generation-baseline-B", 0)
	t.Run("fleet-backup-restore-and-manual-abort", func(t *testing.T) {
		testFleetBackupRecovery(t, f)
	})
	t.Run("release-compiled-reload-LKG-and-idle-shutdown", func(t *testing.T) {
		// No test tags, control flag, profile record or fault hook is needed
		// for real successful reload/LKG/prevention/clean-shutdown outcomes.
		srv := policyserver.NewServer(policyserver.ServerConfig{Insecure: true})
		if err := srv.Store().CreatePolicy(&policyserver.Policy{ID: "release-generation"}, filepath.Join(f.dir, "generation-A.wasm")); err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		active := f.activePolicy(t, "generation-release-active", filepath.Join(f.dir, "generation-A.wasm"))
		d := f.startDaemon(t, "generation-release", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--server", ts.URL, "--agent-id", "release-vm", "--poll-interval", "100ms")
		waitFor(t, "normal-build fleet A acknowledgement", func() bool {
			a, ok := srv.Store().GetAgent("release-vm")
			return ok && a.PolicyID == "release-generation" && a.PolicyVersion == 1 && a.ActivationError == ""
		})
		f.runAudited(t, d, "allowed", "release-A-allowed")
		f.requireFirstDenied(t, "reload-denied", "release-A-denied")
		if err := srv.Store().AddVersion("release-generation", filepath.Join(f.dir, "generation-B.wasm"), nil, true); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(f.dir, "generation-B.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		bHash := fmt.Sprintf("%x", sha256.Sum256(b))
		waitFor(t, "normal-build B acknowledgement after reload", func() bool {
			a, ok := srv.Store().GetAgent("release-vm")
			return ok && a.PolicyVersion == 2 && a.PolicyHash == bHash && a.ActivationError == ""
		})
		f.requireFirstDenied(t, "allowed", "release-B-first-denied")
		f.runAudited(t, d, "reload-denied", "release-B-first-allowed")
		if err := srv.Store().AddVersion("release-generation", filepath.Join(f.dir, "invalid-generation.wasm"), nil, true); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "normal-build rejected compiler artifact retains B acknowledgement", func() bool {
			a, ok := srv.Store().GetAgent("release-vm")
			return ok && a.PolicyVersion == 2 && a.PolicyHash == bHash && a.ActivationError != ""
		})
		f.requireFirstDenied(t, "allowed", "release-LKG-denied")
		f.runAudited(t, d, "reload-denied", "release-LKG-allowed")
		other.runAllowed(t, "first-denied", "outside-release-reload", 0)
		d.stop(t)
	})
	t.Run("opposing-captured-reload-LKG-and-idle-shutdown", func(t *testing.T) {
		control := generationControlDir(t, "reload")
		active := f.activePolicy(t, "generation-active", filepath.Join(f.dir, "generation-A.wasm"))
		d := f.startDaemonBinary(t, "warmor-daemon-profile", "generation-reload", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--generation-vm-control", control)
		t.Cleanup(func() { controlGeneration(t, control, generationControl{}) }) // failure cleanup must unblock before releasing helpers
		f.requireFirstDenied(t, "reload-denied", "generation-A-first-denied")
		controlGeneration(t, control, generationControl{HoldID: 1, HoldPath: filepath.Join(f.work, "allowed")})
		oldPID, releaseOld := heldGenerationHelper(t, f, "allowed", "generation-old-held")
		generationStatus(t, control, "event", 1)
		stopDeny := continuousGenerationDeny(t, f)
		f.requireFirstDenied(t, "first-denied", "generation-old-queued-denial")
		oldAuditPID, releaseOldAudit := heldGenerationHelper(t, f, "rule-audit", "generation-old-audit-held")
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "capture" && e.LSM && e.PID == uint32(oldAuditPID) && e.Generation != nil && *e.Generation == 1
		})
		b, err := os.ReadFile(filepath.Join(f.dir, "generation-B.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		atomicFixtureWrite(t, active, b) // real standalone watcher activates immutable bytes
		generationStatus(t, control, "live", 2)
		generationStatus(t, control, "before-drain", 2)
		if _, err := os.Stat(filepath.Join(control, "retired-1.json")); !os.IsNotExist(err) {
			t.Fatal("old evaluator retired while held event still active")
		}
		// First new operations must see complete B even while A's userspace
		// worker and old ring samples have not drained. No sleep/retry-to-deny.
		f.requireFirstDenied(t, "allowed", "generation-B-first-denied")
		newPID, releaseNew := heldGenerationHelper(t, f, "reload-denied", "generation-new-held")
		_, releaseNewAudit := heldGenerationHelper(t, f, "rule-audit", "generation-new-audit-held")
		other.runAllowed(t, "first-denied", "outside-during-switch", 0)
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "capture" && e.LSM && e.PID == uint32(newPID) && e.Generation != nil && *e.Generation == 2
		})
		controlGeneration(t, control, generationControl{})
		generationStatus(t, control, "retired", 1)
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && e.PID == uint32(oldPID) && e.Generation != nil && *e.Generation == 1 && e.Decision == "DENY" && e.Audit && !e.Attempted
		})
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && e.PID == uint32(newPID) && e.Generation != nil && *e.Generation == 2 && e.Decision == "DENY" && e.Audit && !e.Attempted
		})
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && filepath.Base(e.Filename) == "first-denied" && e.Generation != nil && *e.Generation == 1 && e.KernelDenied && e.Decision == "DENY"
		})
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && filepath.Base(e.Filename) == "allowed" && e.Generation != nil && *e.Generation == 2 && e.KernelDenied && e.Decision == "DENY"
		})
		for _, pid := range []uint32{uint32(oldPID), uint32(newPID)} {
			d.requireEvent(t, func(e streaming.SecurityEvent) bool {
				return e.PID == pid && e.CgroupID == scope && e.Decision == "deny" && e.AuditOnly && !e.Enforced && !e.EnforcementAttempted
			})
		}
		// Both generations must also drain same-verdict audit work, including
		// old samples queued while the event worker was held.
		for _, expected := range []struct {
			id       uint64
			decision string
			audit    bool
		}{{1, "DENY", true}, {2, "DENY", true}} {
			requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
				return e.Phase == "decision" && e.LSM && e.Generation != nil && *e.Generation == expected.id && filepath.Base(e.Filename) == "rule-audit" && e.Decision == expected.decision && e.Audit == expected.audit && !e.KernelDenied && !e.Enforced && !e.Attempted
			})
		}
		releaseOld()
		releaseNew()
		releaseOldAudit()
		releaseNewAudit()
		// Invalid compiler output must not become a new generation or create
		// a clear/rebuild window. Actual enforcer load rejects it; B is LKG.
		d.rejectReload(t, active)
		// Stop the workload only after LKG probes: the invariant deny loop
		// spans live publication AND the rejected update's recovery boundary.
		f.requireFirstDenied(t, "allowed", "generation-LKG-denied")
		f.runAllowed(t, "reload-denied", "generation-LKG-allowed", 0)
		stopDeny()
		// Idle rings: no further operation is needed to wake Stop/Close.
		d.stop(t) // actual SIGTERM exit 0, never harness SIGKILL as success
		checkGenerationVerdicts(t, control, scope)
	})
	t.Run("fleet-live-durable-and-drain-pending-no-false-ack", func(t *testing.T) {
		control := generationControlDir(t, "fleet")
		srv := policyserver.NewServer(policyserver.ServerConfig{Insecure: true})
		if err := srv.Store().CreatePolicy(&policyserver.Policy{ID: "generation"}, filepath.Join(f.dir, "generation-A.wasm")); err != nil {
			t.Fatal(err)
		}
		var receiptMu sync.Mutex
		var receipts []generationHeartbeatReceipt
		var receiptErrors []string
		handler := srv.Handler()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Capture arrival BEFORE body decoding or phase reads. A later
			// retirement may not excuse an acknowledgement already received.
			receivedNS, clockErr := generationMonotonicNow()
			if r.URL.Path == "/api/v1/heartbeat" {
				body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var h policyserver.HeartbeatRequest
				if err := json.Unmarshal(body, &h); err != nil {
					t.Error(err)
				} else {
					receipt := generationHeartbeatReceipt{ReceivedNS: receivedNS, Heartbeat: h}
					retiredNS, retiredErr := generationPhaseTime(control, "retired", 2)
					liveNS, liveErr := generationPhaseTime(control, "live", 3)
					observedNS, observedErr := generationMonotonicNow()
					receipt.LiveNS, receipt.RetiredNS, receipt.ObservedNS = liveNS, retiredNS, observedNS
					validationErr := errors.Join(clockErr, liveErr, retiredErr, observedErr, validateGenerationHeartbeatReceipt(receipt))
					receiptMu.Lock()
					receipts = append(receipts, receipt)
					if validationErr != nil {
						receiptErrors = append(receiptErrors, validationErr.Error())
					}
					receiptMu.Unlock()
				}
			}
			handler.ServeHTTP(w, r)
		}))
		defer ts.Close()
		t.Cleanup(func() {
			receiptMu.Lock()
			defer receiptMu.Unlock()
			data, err := json.MarshalIndent(receipts, "", "  ")
			if err != nil {
				t.Error(err)
				return
			}
			mustWrite(t, filepath.Join(f.dir, "generation-heartbeats.json"), data, 0644)
			for _, err := range receiptErrors {
				t.Error("invalid fleet acknowledgement transcript:", err)
			}
			// Reconcile with completed atomic records too: a live checkpoint
			// racing body decode must not leave a stale-A receipt exempt merely
			// because live.json had not finished its rename on the first read.
			retiredNS, retiredErr := generationPhaseTime(control, "retired", 2)
			liveNS, liveErr := generationPhaseTime(control, "live", 3)
			observedNS, clockErr := generationMonotonicNow()
			if err := errors.Join(retiredErr, liveErr, clockErr); err != nil {
				t.Error(err)
				return
			}
			for _, receipt := range receipts {
				receipt.LiveNS, receipt.RetiredNS, receipt.ObservedNS = liveNS, retiredNS, observedNS
				if err := validateGenerationHeartbeatReceipt(receipt); err != nil {
					t.Errorf("completed phase transcript rejects heartbeat at %d: %v", receipt.ReceivedNS, err)
				}
			}
		})
		active := f.activePolicy(t, "generation-fleet-active", filepath.Join(f.dir, "generation-A.wasm"))
		d := f.startDaemonBinary(t, "warmor-daemon-profile", "generation-fleet", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--generation-vm-control", control, "--server", ts.URL, "--agent-id", "generation-vm", "--poll-interval", "100ms")
		t.Cleanup(func() { controlGeneration(t, control, generationControl{}) })
		// Initial desired A is reactivated by fleet once; the live B below
		// must remain generation 3 across every failed recovery attempt.
		waitFor(t, "fleet A acknowledged", func() bool {
			a, ok := srv.Store().GetAgent("generation-vm")
			return ok && a.PolicyVersion == 1 && a.PolicyID == "generation" && a.PolicyHash != "" && a.ActivationError == ""
		})
		generationStatus(t, control, "retired", 1)
		controlGeneration(t, control, generationControl{FailDurable: true, FailDrain: true})
		if err := srv.Store().AddVersion("generation", filepath.Join(f.dir, "generation-B.wasm"), nil, true); err != nil {
			t.Fatal(err)
		}
		generationStatus(t, control, "live", 3)
		generationStatus(t, control, "durable-sync", 3)
		assertPending := func(message string) {
			t.Helper()
			waitFor(t, "unknown/error fleet acknowledgement: "+message, func() bool {
				a, ok := srv.Store().GetAgent("generation-vm")
				return ok && a.PolicyID == "" && a.PolicyHash == "" && a.PolicyVersion == 0 && strings.Contains(a.ActivationError, message)
			})
		}
		assertPending("durable-sync")
		f.requireFirstDenied(t, "allowed", "fleet-pending-durable-denied")
		f.runAllowed(t, "reload-denied", "fleet-pending-durable-allowed", 0)
		// Failed disk barrier rolled back disk only, never live B.
		aBytes, err := os.ReadFile(filepath.Join(f.dir, "generation-A.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, "durable fault restores old boot revision", func() bool { onDisk, err := os.ReadFile(active); return err == nil && bytes.Equal(onDisk, aBytes) })
		controlGeneration(t, control, generationControl{FailDrain: true})
		generationStatus(t, control, "before-drain", 3)
		assertPending("pending drain")
		f.requireFirstDenied(t, "allowed", "fleet-pending-drain-denied")
		f.runAllowed(t, "reload-denied", "fleet-pending-drain-allowed", 0)
		if _, err := os.Stat(filepath.Join(control, "retired-2.json")); !os.IsNotExist(err) {
			t.Fatal("pending drain retired previous evaluator")
		}
		controlGeneration(t, control, generationControl{})
		generationStatus(t, control, "retired", 2)
		bBytes, err := os.ReadFile(filepath.Join(f.dir, "generation-B.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		bHash := fmt.Sprintf("%x", sha256.Sum256(bBytes))
		waitFor(t, "fleet B acknowledged only after same-generation recovery", func() bool {
			a, ok := srv.Store().GetAgent("generation-vm")
			return ok && a.PolicyID == "generation" && a.PolicyVersion == 2 && a.PolicyHash == bHash && a.ActivationError == ""
		})
		if _, err := os.Stat(filepath.Join(control, "live-4.json")); !os.IsNotExist(err) {
			t.Fatal("pending retry republished a third candidate")
		}
		f.requireFirstDenied(t, "allowed", "fleet-recovered-denied")
		f.runAllowed(t, "reload-denied", "fleet-recovered-allowed", 0)
		other.runAllowed(t, "first-denied", "outside-after-recovery", 0)
		mustWrite(t, filepath.Join(f.dir, "generation-fleet.metrics"), []byte(d.scrape()), 0644)
		d.stop(t)
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && e.Generation != nil && *e.Generation == 3 && filepath.Base(e.Filename) == "allowed" && e.KernelDenied && e.Enforced && !e.Attempted
		})
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && e.Generation != nil && *e.Generation == 3 && filepath.Base(e.Filename) == "reload-denied" && e.Audit && !e.KernelDenied && !e.Enforced && !e.Attempted
		})
		for _, e := range readGenerationEvidence(t, control) {
			if e.Generation == nil || e.CgroupID != scope || (e.LSM && *e.Generation != e.KernelGeneration) {
				t.Fatalf("fleet recovery lost captured generation/scope: %+v", e)
			}
		}
	})
	t.Run("durable-failure-restart-loads-last-durable", func(t *testing.T) {
		control := generationControlDir(t, "durablerestart")
		srv := policyserver.NewServer(policyserver.ServerConfig{Insecure: true})
		if err := srv.Store().CreatePolicy(&policyserver.Policy{ID: "durablerestart"}, filepath.Join(f.dir, "generation-A.wasm")); err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		active := f.activePolicy(t, "generation-durablerestart-active", filepath.Join(f.dir, "generation-A.wasm"))
		d := f.startDaemonBinary(t, "warmor-daemon-profile", "generation-durablerestart", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--generation-vm-control", control, "--server", ts.URL, "--agent-id", "durable-restart-vm", "--poll-interval", "100ms")
		t.Cleanup(func() { controlGeneration(t, control, generationControl{}) })
		waitFor(t, "initial durable A acknowledged", func() bool {
			a, ok := srv.Store().GetAgent("durable-restart-vm")
			return ok && a.PolicyVersion == 1 && a.PolicyID == "durablerestart" && a.ActivationError == ""
		})
		generationStatus(t, control, "retired", 1)

		// Flip kernel pointer to B, then fail durableCommit and stop before any retry.
		controlGeneration(t, control, generationControl{FailDurable: true})
		if err := srv.Store().AddVersion("durablerestart", filepath.Join(f.dir, "generation-B.wasm"), nil, true); err != nil {
			t.Fatal(err)
		}
		generationStatus(t, control, "live", 3)
		generationStatus(t, control, "durable-sync", 3)
		waitFor(t, "unknown/error heartbeat after durable failure", func() bool {
			a, ok := srv.Store().GetAgent("durable-restart-vm")
			return ok && a.PolicyID == "" && a.PolicyHash == "" && a.PolicyVersion == 0 && strings.Contains(a.ActivationError, "durable-sync")
		})
		aBytes, err := os.ReadFile(filepath.Join(f.dir, "generation-A.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, "durable failure restores last durable revision A on disk", func() bool {
			onDisk, err := os.ReadFile(active)
			return err == nil && bytes.Equal(onDisk, aBytes)
		})
		// While the first daemon is still running, live kernel enforcement is B.
		f.requireFirstDenied(t, "allowed", "durable-restart-live-B-denied")
		f.runAllowed(t, "reload-denied", "durable-restart-live-B-allowed", 0)

		// Stop before retrying durableCommit, then restart fresh on the same path.
		// Without --server, restart must select last durable A (not unpublished live B).
		d.stop(t)
		restarted := f.startDaemon(t, "generation-durablerestart-after", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s")
		f.requireFirstDenied(t, "reload-denied", "durable-restart-after-A-denied")
		f.runAudited(t, restarted, "allowed", "durable-restart-after-A-audited")
		other.runAllowed(t, "first-denied", "outside-durable-restart", 0)
		restarted.stop(t)
	})
	t.Run("SIGTERM-cancels-held-generation-worker", func(t *testing.T) {
		control := generationControlDir(t, "shutdown")
		d := f.startDaemonBinary(t, "warmor-daemon-profile", "generation-worker-stop", filepath.Join(f.dir, "generation-A.wasm"), "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--generation-vm-control", control)
		controlGeneration(t, control, generationControl{HoldID: 1, HoldPath: filepath.Join(f.work, "allowed")})
		_, release := heldGenerationHelper(t, f, "allowed", "generation-stop-held")
		t.Cleanup(func() { controlGeneration(t, control, generationControl{}) })
		generationStatus(t, control, "event", 1)
		// Event-loop work is deliberately pending and sensors have no further
		// wakeup-producing operations. Cancellation, not a synthetic event,
		// must release the lease and close both generations safely.
		d.stop(t)
		release()
	})
	t.Run("map-write-failure-keeps-old-generation-no-gap", func(t *testing.T) {
		control := generationControlDir(t, "mapfault")
		active := f.activePolicy(t, "generation-mapfault-active", filepath.Join(f.dir, "generation-A.wasm"))
		d := f.startDaemonBinary(t, "warmor-daemon-profile", "generation-mapfault", active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s", "--generation-vm-control", control)
		t.Cleanup(func() { controlGeneration(t, control, generationControl{}) })

		// Generation 1 (A) is live: reload-denied is EPERM, allowed is audited.
		f.requireFirstDenied(t, "reload-denied", "mapfault-A-first-denied")
		f.runAudited(t, d, "allowed", "mapfault-A-audited")

		// Publish B cleanly as generation 2. B denies "allowed", which gives
		// the fault window an anchor whose verdict would change if a rejected
		// third publication ever became live.
		b, err := os.ReadFile(filepath.Join(f.dir, "generation-B.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		atomicFixtureWrite(t, active, b)
		generationStatus(t, control, "live", 2)
		f.requireFirstDenied(t, "allowed", "mapfault-B-first-denied")

		// Hold real generation-2 work so the old evaluator is demonstrably
		// still serving captured events at the moment publication is faulted.
		controlGeneration(t, control, generationControl{HoldID: 2, HoldPath: filepath.Join(f.work, "reload-denied")})
		heldPID, releaseHeld := heldGenerationHelper(t, f, "reload-denied", "mapfault-B-held")
		generationStatus(t, control, "event", 2)
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "capture" && e.LSM && e.PID == uint32(heldPID) && e.Generation != nil && *e.Generation == 2
		})
		stopDeny := continuousDenyOf(t, f, "allowed", "mapfault-old-generation-deny")

		// A's bytes become a third candidate. The profile fails immediately
		// before the kernel's single outer-map write: no live-3, no userspace
		// swap, no durable pointer, and the old generation keeps serving.
		controlGeneration(t, control, generationControl{HoldID: 2, HoldPath: filepath.Join(f.work, "reload-denied"), FailActivate: true})
		a, err := os.ReadFile(filepath.Join(f.dir, "generation-A.wasm"))
		if err != nil {
			t.Fatal(err)
		}
		atomicFixtureWrite(t, active, a)
		generationStatus(t, control, "activate", 3)
		if _, err := os.Stat(filepath.Join(control, "live-3.json")); !os.IsNotExist(err) {
			t.Fatal("faulted candidate reached kernel publication")
		}
		// First attempt at the deny anchor must still be EPERM, and the
		// captured verdict must still belong to the old (generation-2) map.
		f.requireFirstDenied(t, "allowed", "mapfault-fault-window-first-denied")
		requireGenerationEvidence(t, control, func(e daemonGenerationEvidence) bool {
			return e.Phase == "decision" && e.LSM && e.Generation != nil && *e.Generation == 2 &&
				filepath.Base(e.Filename) == "allowed" && e.KernelDenied && e.Decision == "DENY" && e.Enforced && !e.Audit && !e.Attempted
		})
		logData, err := os.ReadFile(filepath.Join(f.dir, "generation-mapfault.log"))
		if err != nil || !strings.Contains(string(logData), "map-write failure at kernel generation publication") {
			t.Fatalf("daemon did not surface publication failure: %v", err)
		}
		releaseHeld()
		stopDeny()
		d.stop(t)
		checkGenerationVerdicts(t, control, scope)
	})
	t.Run("clean-restart-first-denied-persists", func(t *testing.T) {
		// Same immutable policy path on both launches. d.stop delegates to
		// awaitOutcomeDaemonExit, so a non-SIGTERM/nonzero exit cannot stand
		// in for the clean stop required before the restart.
		active := f.activePolicy(t, "generation-restart-active", filepath.Join(f.dir, "generation-B.wasm"))
		launch := func(name string) {
			d := f.startDaemon(t, name, active, "--experimental-atomic-generations", "--default-deny", "--eval-timeout", "2s")
			// First eligible attempt on every launch must be EPERM, with a
			// fresh marker so neither launch can reuse a cached verdict.
			f.requireFirstDenied(t, "allowed", name+"-first-denied")
			d.stop(t)
		}
		launch("generation-restart-before")
		launch("generation-restart-after")
	})
}
