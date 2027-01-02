//go:build linux && integration

package enforcer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/kernelmap"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/platform"
	"github.com/yasindce1998/warmor/internal/policyhost"
	"github.com/yasindce1998/warmor/internal/wasm"
	"github.com/yasindce1998/warmor/pkg/api"
	"golang.org/x/sys/unix"
)

const (
	phase3ProbeDir = "/tmp/warmor-phase3-probes"
	phase3ProbeA   = "/tmp/warmor-phase3-probes/probe-a"
	phase3ProbeB   = "/tmp/warmor-phase3-probes/probe-b"
)

func phase3ArtifactDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("WARMOR_PHASE3_ARTIFACTS")
	if dir == "" {
		t.Fatal("WARMOR_PHASE3_ARTIFACTS must be set to the prepared artifact directory")
	}
	return dir
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free metrics port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestPreparePhase3VMArtifacts runs on the build host only to compile two
// opposing real YAML policies with complete exec+connect static domains.
func TestPreparePhase3VMArtifacts(t *testing.T) {
	if os.Getenv("WARMOR_PHASE3_PREPARE") != "1" {
		t.Skip("explicit runner preparation only")
	}
	if !compiler.CargoAvailable() {
		t.Fatal("Phase 3 VM acceptance requires real Cargo/wasm32 compilation")
	}
	dir := phase3ArtifactDir(t)
	for _, variant := range []string{"A", "B"} {
		aMode, bMode := "    mode: audit\n", ""
		if variant == "B" {
			aMode, bMode = "", "    mode: audit\n"
		}
		source := fmt.Sprintf(`name: phase3-vm-%s
version: 1
default_action: deny
rules:
  - name: probe-a-rule
    event: process
    conditions:
      all:
        - path: {eq: %q}
    action: deny
%s  - name: probe-b-rule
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
`, variant, phase3ProbeA, aMode, phase3ProbeB, bMode)
		yamlPath := filepath.Join(dir, "phase3-"+variant+".yaml")
		wasmPath := filepath.Join(dir, "phase3-"+variant+".wasm")
		if err := os.WriteFile(yamlPath, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
		pol, err := compiler.Parse([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		built, err := compiler.Build(pol, compiler.BuildOptions{OutputPath: wasmPath})
		if err != nil {
			t.Fatal(err)
		}
		compiler.Cleanup(built)

		rt, err := wasm.NewRuntime(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.LoadPolicy(context.Background(), wasmPath); err != nil {
			_ = rt.Close(context.Background())
			t.Fatal(err)
		}
		pool, err := wasm.NewPool(context.Background(), rt, 1)
		if err != nil {
			_ = rt.Close(context.Background())
			t.Fatal(err)
		}
		eval := wasm.NewPolicyEvaluator(pool, "phase3-prepare")
		if !eval.StaticRulesProcess().Eligible || !eval.StaticRulesNetwork().Eligible {
			_ = eval.Close(context.Background())
			_ = rt.Close(context.Background())
			t.Fatalf("compiled phase3-%s policy lacks complete exec+connect static domains", variant)
		}
		resA, errA := eval.Evaluate(context.Background(), &api.Event{Type: api.EventTypeProcess, Filename: phase3ProbeA})
		resB, errB := eval.Evaluate(context.Background(), &api.Event{Type: api.EventTypeProcess, Filename: phase3ProbeB})
		_ = eval.Close(context.Background())
		_ = rt.Close(context.Background())
		if errA != nil || errB != nil || resA.Action != api.ActionDeny || resB.Action != api.ActionDeny ||
			resA.Audit != (variant == "A") || resB.Audit != (variant == "B") {
			t.Fatalf("compiled phase3-%s unexpected semantics: A=%+v(%v) B=%+v(%v)", variant, resA, errA, resB, errB)
		}
	}
}

func requirePhase3VM(t *testing.T) {
	t.Helper()
	if os.Getenv("WARMOR_PHASE3_VM") != "1" || os.Getenv("WARMOR_REQUIRE_BPF_LSM") != "1" {
		t.Skip("Phase 3 real BPF-LSM acceptance is VM-only; use tests/integration/run-phase3-vm.sh")
	}
	initExe, err := os.Readlink("/proc/1/exe")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(initExe) != "vimto" {
		t.Fatalf("refusing non-vimto /proc/1/exe=%q", initExe)
	}
	ports, err := filepath.Glob("/sys/class/virtio-ports/*/name")
	if err != nil {
		t.Fatal(err)
	}
	seenPorts := map[string]bool{}
	for _, p := range ports {
		if b, err := os.ReadFile(p); err == nil {
			seenPorts[strings.TrimSpace(string(b))] = true
		}
	}
	if !seenPorts["ctrl"] || !seenPorts["stdio"] {
		t.Fatalf("refusing VM test without vimto ctrl/stdio virtio ports (seen=%v)", seenPorts)
	}
	if os.Geteuid() != 0 {
		t.Fatal("Phase 3 VM test must run as root inside vimto")
	}
	lsm, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Fatalf("read /sys/kernel/security/lsm: %v", err)
	}
	if !strings.Contains(string(lsm), "bpf") {
		t.Fatalf("BPF LSM is not active: %q", strings.TrimSpace(string(lsm)))
	}
	if want := os.Getenv("WARMOR_EXPECT_KERNEL_MINOR"); want != "" {
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			t.Fatal(err)
		}
		rel := unix.ByteSliceToString(u.Release[:])
		if !strings.HasPrefix(rel, want+".") {
			t.Fatalf("unexpected guest kernel release %q, want prefix %q.", rel, want)
		}
	}
}

type phase3Meta struct {
	ABI           uint32
	Compiler      string
	DefaultAction string
}

func phase3PolicyMeta(t *testing.T, wasmPath string) phase3Meta {
	t.Helper()
	rt, err := wasm.NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close(context.Background()) }()
	if err := rt.LoadPolicy(context.Background(), wasmPath); err != nil {
		t.Fatal(err)
	}
	pool, err := wasm.NewPool(context.Background(), rt, 1)
	if err != nil {
		t.Fatal(err)
	}
	eval := wasm.NewPolicyEvaluator(pool, "phase3-meta")
	defer func() { _ = eval.Close(context.Background()) }()
	mod := eval.Metadata()
	if mod.Build == nil {
		t.Fatalf("compiled policy %s missing build metadata section", wasmPath)
	}
	return phase3Meta{
		ABI:           mod.ABIVersion,
		Compiler:      mod.Build.Compiler,
		DefaultAction: mod.Build.DefaultAction,
	}
}

func phase3SetupProbesAndCgroup(t *testing.T, name string) (cgPath string, cgFD int) {
	t.Helper()
	if err := os.RemoveAll(phase3ProbeDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(phase3ProbeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(phase3ProbeDir) })
	bin, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{phase3ProbeA, phase3ProbeB} {
		if err := os.WriteFile(p, bin, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cgPath = filepath.Join("/sys/fs/cgroup", fmt.Sprintf("warmor-phase3-%s-%d", name, os.Getpid()))
	if err := os.Mkdir(cgPath, 0o755); err != nil {
		t.Fatalf("create private cgroup v2 %s: %v", cgPath, err)
	}
	f, err := os.Open(cgPath)
	if err != nil {
		_ = os.Remove(cgPath)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.Close()
		_ = os.Remove(cgPath)
	})
	return cgPath, int(f.Fd())
}

func assertCgroupExec(t *testing.T, cgFD int, path string, wantBlocked bool) {
	t.Helper()
	cmd := exec.Command(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}
	err := cmd.Run()
	if wantBlocked {
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("exec %s inside cgroup: got %v, want EPERM", path, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("exec %s inside cgroup: got %v, want nil", path, err)
	}
}

type vmFaultPolicyGenerations struct {
	inner platform.PolicyGenerations
	mu    sync.Mutex
	// One-shot fault hooks; nil delegates straight to the real BPF-LSM kernel.
	prepareErr error
	drainErr   error
}

func (g *vmFaultPolicyGenerations) Prepare(id uint64, spec kernelmap.GenerationSpec) error {
	g.mu.Lock()
	err := g.prepareErr
	g.prepareErr = nil
	g.mu.Unlock()
	if err != nil {
		return err
	}
	return g.inner.Prepare(id, spec)
}

func (g *vmFaultPolicyGenerations) Activate(id uint64) error { return g.inner.Activate(id) }
func (g *vmFaultPolicyGenerations) Abort(id uint64) error    { return g.inner.Abort(id) }
func (g *vmFaultPolicyGenerations) AcknowledgeDrain(id uint64) error {
	return g.inner.AcknowledgeDrain(id)
}
func (g *vmFaultPolicyGenerations) SyncEvent(id uint64, ev *api.Event, action uint8, audit bool) error {
	return g.inner.SyncEvent(id, ev, action, audit)
}

func (g *vmFaultPolicyGenerations) Drain(ctx context.Context) error {
	g.mu.Lock()
	err := g.drainErr
	g.drainErr = nil
	g.mu.Unlock()
	if err != nil {
		return err
	}
	return g.inner.Drain(ctx)
}

type vmFaultPlatform struct {
	real platform.Platform
	gp   platform.GenerationPlatform
	gens *vmFaultPolicyGenerations
}

func newVMFaultPlatform(t *testing.T, cfg platform.Config) *vmFaultPlatform {
	t.Helper()
	realPlat, err := platform.NewLinuxPlatform(platform.LinuxConfig(cfg))
	if err != nil {
		t.Fatalf("NewLinuxPlatform: %v", err)
	}
	gp, ok := realPlat.(platform.GenerationPlatform)
	if !ok {
		_ = realPlat.Close()
		t.Fatal("LinuxPlatform does not implement GenerationPlatform")
	}
	return &vmFaultPlatform{real: realPlat, gp: gp}
}

func (p *vmFaultPlatform) Name() string                   { return p.real.Name() }
func (p *vmFaultPlatform) Load(ctx context.Context) error { return p.real.Load(ctx) }
func (p *vmFaultPlatform) Start(ctx context.Context, ch chan<- *api.Event) error {
	return p.real.Start(ctx, ch)
}
func (p *vmFaultPlatform) Stop() error                              { return p.real.Stop() }
func (p *vmFaultPlatform) Close() error                             { return p.real.Close() }
func (p *vmFaultPlatform) Capabilities() platform.Capabilities      { return p.real.Capabilities() }
func (p *vmFaultPlatform) PolicyMap() any                           { return p.real.PolicyMap() }
func (p *vmFaultPlatform) SetEventCapture(fn func(*api.Event) bool) { p.gp.SetEventCapture(fn) }
func (p *vmFaultPlatform) LSMBlocking() bool {
	lb, ok := p.real.(platform.LSMBlocking)
	return ok && lb.LSMBlocking()
}
func (p *vmFaultPlatform) PolicyGenerations() platform.PolicyGenerations {
	inner := p.gp.PolicyGenerations()
	if inner == nil {
		return nil
	}
	if p.gens == nil {
		p.gens = &vmFaultPolicyGenerations{inner: inner}
	}
	return p.gens
}

func stageSignedWASM(t *testing.T, root, revision string, key ed25519.PrivateKey, data []byte) string {
	t.Helper()
	dir := filepath.Join(root, revision)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "module.wasm")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", ed25519.Sign(key, data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func installPhase3PolicyHost(t *testing.T) policyhost.Config {
	t.Helper()
	src := os.Getenv("WARMOR_PHASE3_POLICY_HOST")
	wantDigest := strings.TrimSpace(os.Getenv("WARMOR_PHASE3_POLICY_HOST_SHA256"))
	if src == "" || wantDigest == "" {
		t.Fatal("WARMOR_PHASE3_POLICY_HOST and WARMOR_PHASE3_POLICY_HOST_SHA256 must be set")
	}
	const installDir = "/run/warmor-phase3"
	_ = os.RemoveAll(installDir)
	if err := os.Mkdir(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(installDir) })
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	gotDigest := hex.EncodeToString(sum[:])
	if gotDigest != wantDigest {
		t.Fatalf("warmor-policy-host SHA-256 mismatch: got %s want %s", gotDigest, wantDigest)
	}
	dst := filepath.Join(installDir, "warmor-policy-host")
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
	c := DefaultSupervisedConfig(dst, gotDigest, 2*time.Second)
	c.LoadTimeout = 5 * time.Second
	return c
}

func verifyAssignmentVM(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, target assignment.Target,
	seq, version uint64, meta phase3Meta, mod []byte, clock assignment.Clock) (assignment.Policy, assignment.Verified) {
	t.Helper()
	trust := assignment.Trust{"vm-signer": assignment.Key{Public: pub, Target: target}}
	d := assignment.Deployment{
		Format: assignment.Format,
		KeyID:  "vm-signer",
		Target: target,
		Policy: assignment.Policy{
			ID:       "phase3-policy",
			Version:  version,
			SHA256:   assignment.Digest(mod),
			ABI:      meta.ABI,
			Compiler: meta.Compiler,
			Posture: assignment.Posture{
				Mode:               "enforce",
				DefaultAction:      meta.DefaultAction,
				RequireDefaultDeny: true,
			},
		},
		Sequence:  seq,
		IssuedAt:  1800000000,
		ExpiresAt: 1800003600,
	}
	env, err := assignment.Sign(priv, d)
	if err != nil {
		t.Fatal(err)
	}
	v, err := assignment.Verify(env, mod, trust, assignment.VerifyOptions{
		Target:           target,
		Clock:            clock,
		SupportedABIs:    []uint32{meta.ABI},
		AllowedCompilers: []string{meta.Compiler},
		MaxLifetime:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d.Policy, v
}

func TestPhase3VM_Requirements(t *testing.T) {
	requirePhase3VM(t)
	dir := phase3ArtifactDir(t)
	for _, name := range []string{"phase3-A.wasm", "phase3-B.wasm"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err != nil || st.Size() == 0 {
			t.Fatalf("missing prepared module %s: %v", name, err)
		}
	}
	_ = installPhase3PolicyHost(t)
}

// Phase 3.1 real BPF-LSM VM acceptance: signed fleet assignments + real
// agentstore.Store + real Linux PolicyGenerations pointer swap and EPERM checks.
// Keeps errSignedAssignmentGenerationsStartup/Activate intact.
func TestPhase3VM_SignedAssignmentGenerations(t *testing.T) {
	requirePhase3VM(t)
	dir := phase3ArtifactDir(t)
	modA, err := os.ReadFile(filepath.Join(dir, "phase3-A.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	modB, err := os.ReadFile(filepath.Join(dir, "phase3-B.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	metaA := phase3PolicyMeta(t, filepath.Join(dir, "phase3-A.wasm"))
	metaB := phase3PolicyMeta(t, filepath.Join(dir, "phase3-B.wasm"))

	cgPath, cgFD := phase3SetupProbesAndCgroup(t, "p31")
	artPub, artPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assignPub, assignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pathA := stageSignedWASM(t, root, "revision-1", artPriv, modA)
	pathB := stageSignedWASM(t, root, "revision-2", artPriv, modB)
	badPath := stageSignedWASM(t, root, "revision-bad", artPriv, []byte("not-wasm"))
	target := assignment.Target{Scope: "vm/phase3-1", Audience: "vm-node"}
	clock := assignment.Clock{Now: time.Unix(1800000001, 0), Trusted: true}

	// Production startup guard remains intact.
	pA, vA := verifyAssignmentVM(t, assignPriv, assignPub, target, 1, 1, metaA, modA, clock)
	_, vB := verifyAssignmentVM(t, assignPriv, assignPub, target, 2, 2, metaB, modB, clock)
	if g, gErr := New(context.Background(), pathA, &Options{
		MetricsPort: freeTCPPort(t), LSMEnforce: true, RequireLSM: true, DefaultDeny: true,
		AtomicGenerations: true, PolicyVerifyKey: artPub, SignedAssignment: &pA,
	}); !errors.Is(gErr, errSignedAssignmentGenerationsStartup) || g != nil {
		t.Fatalf("startup refusal guard changed: e=%v err=%v", g, gErr)
	}

	var vmPlat *vmFaultPlatform
	oldNew := newPlatform
	newPlatform = func(cfg platform.Config) (platform.Platform, error) {
		vmPlat = newVMFaultPlatform(t, cfg)
		return vmPlat, nil
	}
	defer func() { newPlatform = oldNew }()

	e, err := New(context.Background(), pathA, &Options{
		MetricsPort: freeTCPPort(t), LSMEnforce: true, RequireLSM: true, DefaultDeny: true,
		AtomicGenerations: true, PolicyVerifyKey: artPub, CgroupFilter: []string{cgPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	if !vmPlat.LSMBlocking() {
		t.Fatal("real BPF-LSM blocking did not initialize")
	}
	// Production activate guard remains intact.
	if err := e.ActivateAssignment(pathB, pA, func() error { return nil }); !errors.Is(err, errSignedAssignmentGenerationsActivate) {
		t.Fatalf("ActivateAssignment refusal guard changed: %v", err)
	}

	// Initial gen 1 enforces policy A: probe-a allowed (audit), probe-b EPERM.
	assertCgroupExec(t, cgFD, phase3ProbeA, false)
	assertCgroupExec(t, cgFD, phase3ProbeB, true)

	statePath := filepath.Join(root, "assignment.json")
	store, err := agentstore.Create(statePath, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// 1. Pre-pointer-flip failures (invalid WASM + Prepare error) keep gen 1 live and HighWater 0.
	commitCalls := 0
	commitA := func() error {
		commitCalls++
		return store.Commit(vA, "revision-1", clock)
	}
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: badPath}, commitA, nil); err == nil {
		t.Fatal("invalid WASM accepted")
	}
	vmPlat.gens.mu.Lock()
	vmPlat.gens.prepareErr = errors.New("injected prepare failure")
	vmPlat.gens.mu.Unlock()
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: pathB}, commitA, nil); err == nil {
		t.Fatal("prepare failure succeeded")
	}
	if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 0 || commitCalls != 0 {
		t.Fatalf("pre-flip failure mutated store: snap=%+v commits=%d err=%v", snap, commitCalls, sErr)
	}
	assertCgroupExec(t, cgFD, phase3ProbeA, false)
	assertCgroupExec(t, cgFD, phase3ProbeB, true)

	// 2. Post-pointer-flip ErrClock on policy B -> real kernel flips to B (probe-a EPERM, probe-b allowed),
	//    store remains at HighWater 0 across reopen, path-change and tamper refused, retry resolves same gen.
	badClock := clock
	badClock.Trusted = false
	commitB := func() error {
		commitCalls++
		return store.Commit(vB, "revision-2", badClock)
	}
	err = e.activateGenerationCandidate(generationCandidateSpec{path: pathB}, commitB, nil)
	if !errors.Is(err, ErrActivationPending) || !errors.Is(err, assignment.ErrClock) {
		t.Fatalf("expected ErrActivationPending+ErrClock, got %v", err)
	}
	liveGen := e.generations.current
	// Real kernel pointer already flipped to B!
	assertCgroupExec(t, cgFD, phase3ProbeA, true)
	assertCgroupExec(t, cgFD, phase3ProbeB, false)

	// Simulate restart on durable store.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = agentstore.Open(statePath, target)
	if err != nil {
		t.Fatal(err)
	}
	if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 0 {
		t.Fatalf("reopened store leaked uncommitted gen: %+v %v", snap, sErr)
	}
	// Path change refused while pending.
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: pathA}, commitA, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected pending path refusal, got %v", err)
	}
	// Restore valid clock and retry same immutable path -> commits HighWater 2 without new gen.
	badClock = clock
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: pathB}, commitB, nil); err != nil {
		t.Fatalf("retry of pending revision-2 failed: %v", err)
	}
	if e.generations.current != liveGen || e.generations.pending != nil {
		t.Fatalf("retry did not preserve liveGen=%d: current=%d pending=%v", liveGen, e.generations.current, e.generations.pending)
	}

	// 3. Drain failure after durable store.Commit for seq 3 (policy A back): commit runs once,
	//    drain retry finishes without re-invoking commit, replay returns ErrReplay.
	_, v3 := verifyAssignmentVM(t, assignPriv, assignPub, target, 3, 3, metaA, modA, clock)
	path3 := stageSignedWASM(t, root, "revision-3", artPriv, modA)
	commit3Calls := 0
	commit3 := func() error {
		commit3Calls++
		return store.Commit(v3, "revision-3", clock)
	}
	vmPlat.gens.mu.Lock()
	vmPlat.gens.drainErr = errors.New("injected drain timeout")
	vmPlat.gens.mu.Unlock()
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path3}, commit3, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
	}
	// Real kernel pointer now enforces policy A again.
	assertCgroupExec(t, cgFD, phase3ProbeA, false)
	assertCgroupExec(t, cgFD, phase3ProbeB, true)
	if err := e.activateGenerationCandidate(generationCandidateSpec{path: path3}, commit3, nil); err != nil {
		t.Fatalf("drain retry failed: %v", err)
	}
	if commit3Calls != 1 {
		t.Fatalf("drain retry re-invoked durable commit: calls=%d", commit3Calls)
	}
	if err := store.Commit(v3, "revision-3", clock); !errors.Is(err, agentstore.ErrReplay) {
		t.Fatalf("expected ErrReplay after durable commit, got %v", err)
	}
}

// Phase 3.2 real BPF-LSM VM acceptance: signed controller publication + real
// publication.CheckpointStore + real Linux PolicyGenerations + receipt identity.
// Keeps errSignedControllerAuditOnly intact.
func TestPhase3VM_ControllerPublicationGenerations(t *testing.T) {
	requirePhase3VM(t)
	dir := phase3ArtifactDir(t)
	modA, err := os.ReadFile(filepath.Join(dir, "phase3-A.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	modB, err := os.ReadFile(filepath.Join(dir, "phase3-B.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	metaA := phase3PolicyMeta(t, filepath.Join(dir, "phase3-A.wasm"))
	metaB := phase3PolicyMeta(t, filepath.Join(dir, "phase3-B.wasm"))
	cgPath, _ := phase3SetupProbesAndCgroup(t, "p32")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	target := publication.Target{InstallationID: "vm-install", Namespace: "warmor", Name: "effective"}
	trust, err := publication.NewTrustRevision(publication.Trust{
		Target: target, Era: "e1", Keys: map[string]ed25519.PublicKey{"signer": pub},
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	storeDir := t.TempDir()
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := publication.EnrollCheckpointStore(storeDir, trust, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	journal := []byte(`{"version":1,"watchNamespace":"","sources":[]}`)
	signPub := func(seq uint64, abi uint32, meta phase3Meta, art []byte, epoch string) publication.Verified {
		t.Helper()
		p := publication.Publication{
			Format: publication.Format, Target: target, Era: "e1", KeyID: "signer",
			Sequence: seq, Epoch: nodereceipt.Digest([]byte(epoch)), Revision: "effective:vm",
			ArtifactDigest: nodereceipt.Digest(art), SnapshotDigest: nodereceipt.Digest(journal),
			Compiler: "controller/vm", ArtifactCompiler: meta.Compiler, ABI: abi,
			DefaultAction: meta.DefaultAction, Posture: publication.Posture{Audit: true},
			Sources: []publication.Source{},
		}
		wire, err := publication.Sign(priv, p, art, journal)
		if err != nil {
			t.Fatal(err)
		}
		floor, err := store.InstallTrust(trust)
		if err != nil {
			t.Fatal(err)
		}
		v, err := publication.VerifyArtifact(wire, art, trust.VerificationTrust(), floor)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	v1 := signPub(1, metaA.ABI, metaA, modA, "ep-1")
	vBad := signPub(2, metaB.ABI+1, metaB, modB, "ep-bad-abi")
	v2 := signPub(2, metaB.ABI, metaB, modB, "ep-2")
	v3 := signPub(3, metaA.ABI, metaA, modA, "ep-3")

	// Production refusal guard remains intact.
	guardPlat := newVMFaultPlatform(t, platform.Config{AuditMode: true, RequireLSM: true, CgroupFilter: []string{cgPath}})
	if g, gErr := NewControllerPublication(context.Background(), v1, &Options{
		Platform: guardPlat, AuditMode: true, RequireLSM: true, AtomicGenerations: true, MetricsPort: freeTCPPort(t),
	}, func() error { return store.Commit(v1, trust) }); !errors.Is(gErr, errSignedControllerAuditOnly) || g != nil {
		_ = guardPlat.Close()
		t.Fatalf("signed controller + atomic refusal guard changed: e=%v err=%v", g, gErr)
	}
	_ = guardPlat.Close()

	vmPlat := newVMFaultPlatform(t, platform.Config{AuditMode: true, RequireLSM: true, CgroupFilter: []string{cgPath}})
	e, err := NewControllerPublication(context.Background(), v1, &Options{
		Platform: vmPlat, AuditMode: true, RequireLSM: true, MetricsPort: freeTCPPort(t),
	}, func() error { return store.Commit(v1, trust) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if err := e.enableGenerations(vmPlat); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}

	specFor := func(v publication.Verified) generationCandidateSpec {
		m := nodereceipt.ManifestForPublication(v)
		return generationCandidateSpec{
			path:   controllerPolicyName,
			data:   v.Artifact(),
			check:  func(ev Evaluator) error { return checkControllerPublication(ev, m) },
			onSwap: func() { e.setControllerActivation(m) },
		}
	}

	// 1. Invalid ABI rejected before Prepare; no controllerFault, seq 1 retained.
	if err := e.activateGenerationCandidate(specFor(vBad), func() error {
		t.Fatal("invalid ABI candidate must not commit")
		return nil
	}, nil); err == nil {
		t.Fatal("invalid ABI candidate accepted")
	}
	if e.controllerFault.Load() || e.activation.SignedPublicationID != v1.Checkpoint().ID {
		t.Fatalf("invalid candidate mutated controller state: fault=%v id=%s", e.controllerFault.Load(), e.activation.SignedPublicationID)
	}

	// 2. Post-pointer-flip store failure on seq 2 -> ErrActivationPending, no controllerFault,
	//    reopened store still at seq 1, stale seq 3 refused, retry resolves seq 2.
	failCommit := true
	commit2Calls := 0
	commit2 := func() error {
		commit2Calls++
		if failCommit {
			return errors.New("injected checkpoint store failure")
		}
		return store.Commit(v2, trust)
	}
	if err := e.activateGenerationCandidate(specFor(v2), commit2, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending, got %v", err)
	}
	if e.controllerFault.Load() {
		t.Fatal("pending commit unexpectedly latched controllerFault")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = publication.OpenCheckpointStore(storeDir, target)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.Recover(trust)
	if err != nil || rec.Checkpoint().Sequence != 1 {
		t.Fatalf("reopened store did not retain seq 1: rec=%+v err=%v", rec, err)
	}
	if err := e.activateGenerationCandidate(specFor(v3), func() error { return store.Commit(v3, trust) }, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("mismatched pending seq 3 accepted: %v", err)
	}
	failCommit = false
	if err := e.activateGenerationCandidate(specFor(v2), commit2, nil); err != nil {
		t.Fatalf("retry of seq 2 failed: %v", err)
	}
	if e.activation.SignedPublicationID != v2.Checkpoint().ID || commit2Calls != 2 {
		t.Fatalf("unexpected seq 2 state: id=%s calls=%d", e.activation.SignedPublicationID, commit2Calls)
	}

	// 3. Drain failure after durable commit on seq 3 -> retry completes without re-committing;
	//    reopened store matches active receipt identity.
	commit3Calls := 0
	commit3 := func() error {
		commit3Calls++
		return store.Commit(v3, trust)
	}
	vmPlat.gens.mu.Lock()
	vmPlat.gens.drainErr = errors.New("injected drain timeout")
	vmPlat.gens.mu.Unlock()
	if err := e.activateGenerationCandidate(specFor(v3), commit3, nil); !errors.Is(err, ErrActivationPending) {
		t.Fatalf("expected ErrActivationPending on drain failure, got %v", err)
	}
	if err := e.activateGenerationCandidate(specFor(v3), commit3, nil); err != nil {
		t.Fatalf("drain retry failed: %v", err)
	}
	if commit3Calls != 1 {
		t.Fatalf("drain retry re-invoked CheckpointStore.Commit: calls=%d", commit3Calls)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = publication.OpenCheckpointStore(storeDir, target)
	if err != nil {
		t.Fatal(err)
	}
	rec, err = store.Recover(trust)
	if err != nil || rec.Checkpoint().ID != e.activation.SignedPublicationID || rec.Checkpoint().Sequence != 3 {
		t.Fatalf("receipt identity mismatch across restart: rec=%+v active=%s err=%v", rec, e.activation.SignedPublicationID, err)
	}
}

// Phase 3.3 real BPF-LSM VM acceptance: real standalone warmor-policy-host
// (MaxHosts: 2) + real agentstore.Store + checkAssignment + real BPF-LSM maps
// in both legacy and atomic generation modes. Keeps errSignedDaemonSupervisedUnsupported intact.
func TestPhase3VM_SupervisedSignedAssignment(t *testing.T) {
	requirePhase3VM(t)
	dir := phase3ArtifactDir(t)
	modA, err := os.ReadFile(filepath.Join(dir, "phase3-A.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	modB, err := os.ReadFile(filepath.Join(dir, "phase3-B.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	metaA := phase3PolicyMeta(t, filepath.Join(dir, "phase3-A.wasm"))
	metaB := phase3PolicyMeta(t, filepath.Join(dir, "phase3-B.wasm"))
	pins := []string{assignment.Digest(modA), assignment.Digest(modB)}
	hostBase := installPhase3PolicyHost(t)
	hostBase.TrustedDeclarationDigests = pins

	artPub, artPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assignPub, assignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	target := assignment.Target{Scope: "vm/phase3-3", Audience: "vm-host-node"}
	clock := assignment.Clock{Now: time.Unix(1800000001, 0), Trusted: true}

	for _, tc := range []struct {
		name   string
		atomic bool
	}{
		{"legacy", false},
		{"atomic", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cgPath, cgFD := phase3SetupProbesAndCgroup(t, "p33-"+tc.name)
			root := t.TempDir()
			pathA := stageSignedWASM(t, root, "revision-1", artPriv, modA)
			pathB := stageSignedWASM(t, root, "revision-2", artPriv, modB)
			pA, _ := verifyAssignmentVM(t, assignPriv, assignPub, target, 1, 1, metaA, modA, clock)
			pB, vB := verifyAssignmentVM(t, assignPriv, assignPub, target, 2, 2, metaB, modB, clock)

			// Production refusal guard remains intact in both legacy and atomic modes.
			cfg := hostBase
			if g, gErr := New(context.Background(), pathA, &Options{
				MetricsPort: freeTCPPort(t), LSMEnforce: true, RequireLSM: true, DefaultDeny: true,
				AtomicGenerations: tc.atomic, PolicyVerifyKey: artPub,
				SupervisedBackend: &cfg, SignedAssignment: &pA,
			}); !errors.Is(gErr, errSignedDaemonSupervisedUnsupported) || g != nil {
				t.Fatalf("supervised+signed guard changed (%s): e=%v err=%v", tc.name, g, gErr)
			}

			var vmPlat *vmFaultPlatform
			oldNew := newPlatform
			newPlatform = func(pc platform.Config) (platform.Platform, error) {
				vmPlat = newVMFaultPlatform(t, pc)
				return vmPlat, nil
			}
			defer func() { newPlatform = oldNew }()

			e, err := New(context.Background(), pathA, &Options{
				MetricsPort: freeTCPPort(t), LSMEnforce: true, RequireLSM: true, DefaultDeny: true,
				AtomicGenerations: tc.atomic, PolicyVerifyKey: artPub,
				SupervisedBackend: &cfg, CgroupFilter: []string{cgPath},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = e.Close() })
			if err := e.Start(); err != nil {
				t.Fatal(err)
			}
			assertCgroupExec(t, cgFD, phase3ProbeA, false)
			assertCgroupExec(t, cgFD, phase3ProbeB, true)

			statePath := filepath.Join(root, "assignment.json")
			store, err := agentstore.Create(statePath, target)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })

			// Mismatched child-observed compiler rejected before commit; old host & policy A stay live.
			oldHost := supervisedHost(t, e.evaluator)
			badPolicy := pB
			badPolicy.Compiler = "wrong-compiler"
			if tc.atomic {
				if err := e.activatePolicy(pathB, &badPolicy, func() error {
					t.Fatal("atomic activatePolicy refusal guard bypassed")
					return nil
				}, nil, nil); !errors.Is(err, errSignedAssignmentGenerationsActivate) {
					t.Fatalf("expected errSignedAssignmentGenerationsActivate, got %v", err)
				}
				if err := e.activateGenerationCandidate(generationCandidateSpec{
					path:  pathB,
					check: func(ev Evaluator) error { return e.checkAssignment(ev, badPolicy) },
				}, func() error {
					t.Fatal("mismatched compiler must not commit")
					return nil
				}, nil); !errors.Is(err, assignment.ErrCompatibility) {
					t.Fatalf("expected ErrCompatibility, got %v", err)
				}
			} else {
				if err := e.activatePolicy(pathB, &badPolicy, func() error {
					t.Fatal("mismatched compiler must not commit")
					return nil
				}, nil, nil); !errors.Is(err, assignment.ErrCompatibility) {
					t.Fatalf("expected ErrCompatibility, got %v", err)
				}
			}
			if e.evaluator != oldHost {
				t.Fatal("rejected candidate replaced live host")
			}
			assertCgroupExec(t, cgFD, phase3ProbeA, false)
			assertCgroupExec(t, cgFD, phase3ProbeB, true)

			if !tc.atomic {
				if err := e.activatePolicy(pathB, &pB, func() error {
					return store.Commit(vB, "revision-2", clock)
				}, nil, nil); err != nil {
					t.Fatalf("legacy supervised activation failed: %v", err)
				}
				if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 2 {
					t.Fatalf("expected HighWater 2, got %+v %v", snap, sErr)
				}
				if _, err := oldHost.Evaluate(context.Background(), nil); !errors.Is(err, policyhost.ErrClosed) {
					t.Fatalf("expected old host closed, got %v", err)
				}
				assertCgroupExec(t, cgFD, phase3ProbeA, true)
				assertCgroupExec(t, cgFD, phase3ProbeB, false)
				return
			}

			// Atomic mode: post-flip ErrClock -> pending, reopened store clean, no 3rd host,
			// retry closes old host and flips real BPF-LSM enforcement to B.
			badClock := clock
			badClock.Trusted = false
			commitCalls := 0
			commitB := func() error {
				commitCalls++
				return store.Commit(vB, "revision-2", badClock)
			}
			candB := generationCandidateSpec{
				path:  pathB,
				check: func(ev Evaluator) error { return e.checkAssignment(ev, pB) },
			}
			err = e.activateGenerationCandidate(candB, commitB, nil)
			if !errors.Is(err, ErrActivationPending) || !errors.Is(err, assignment.ErrClock) {
				t.Fatalf("expected ErrActivationPending+ErrClock, got %v", err)
			}
			assertCgroupExec(t, cgFD, phase3ProbeA, true)
			assertCgroupExec(t, cgFD, phase3ProbeB, false)

			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = agentstore.Open(statePath, target)
			if err != nil {
				t.Fatal(err)
			}
			if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 0 {
				t.Fatalf("reopened store leaked pending commit: %+v %v", snap, sErr)
			}
			// Pending mismatch refused without spawning a 3rd host.
			if err := e.activateGenerationCandidate(generationCandidateSpec{
				path:  pathA,
				check: func(ev Evaluator) error { return e.checkAssignment(ev, pA) },
			}, func() error { return nil }, nil); !errors.Is(err, ErrActivationPending) {
				t.Fatalf("expected pending mismatch refusal, got %v", err)
			}
			badClock = clock
			if err := e.activateGenerationCandidate(candB, commitB, nil); err != nil {
				t.Fatalf("retry of pending revision-2 failed: %v", err)
			}
			if _, err := oldHost.Evaluate(context.Background(), nil); !errors.Is(err, policyhost.ErrClosed) {
				t.Fatalf("expected old host closed after atomic retry, got %v", err)
			}
			if snap, sErr := store.Snapshot(); sErr != nil || snap.HighWater != 2 {
				t.Fatalf("expected HighWater 2, got %+v %v", snap, sErr)
			}
		})
	}
}
