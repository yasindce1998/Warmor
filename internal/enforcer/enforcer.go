package enforcer

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/yasindce1998/warmor/internal/cache"
	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/container"
	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/drift"
	"github.com/yasindce1998/warmor/internal/escape"
	"github.com/yasindce1998/warmor/internal/generationvm"
	"github.com/yasindce1998/warmor/internal/lineage"
	"github.com/yasindce1998/warmor/internal/logging"
	"github.com/yasindce1998/warmor/internal/metrics"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/platform"
	"github.com/yasindce1998/warmor/internal/policyhost"
	"github.com/yasindce1998/warmor/internal/policymeta"
	"github.com/yasindce1998/warmor/internal/streaming"
	"github.com/yasindce1998/warmor/internal/telemetry"
	"github.com/yasindce1998/warmor/internal/version"
	"github.com/yasindce1998/warmor/internal/wasm"
	"github.com/yasindce1998/warmor/pkg/api"
)

// Options configures the enforcer at startup
type Options struct {
	// Platform injects an embedded monitor implementation. Nil uses the native
	// platform. Capability/posture checks still apply; no daemon flag exposes it.
	Platform                platform.Platform
	AuditMode               bool
	LearningMode            bool
	CgroupFilter            []string
	CgroupRoot              string
	CgroupReconcileInterval time.Duration
	MetricsBindAddress      string
	MetricsPort             int
	LogLevel                string
	LSMEnforce              bool
	// RequireLSM refuses to start unless BPF-LSM kernel enforcement can be
	// established (fail-closed startup). Without it, an unsupported kernel
	// degrades to tracepoint-only observation.
	RequireLSM bool
	// RequireEnforcePosture fails startup when LSMEnforce was requested but
	// kernel blocking was not established (LSM unavailable, or the blocking
	// toggle could not be set). Unlike RequireLSM it does not change behavior
	// when enforcement was not requested, and it is off by default so existing
	// deployments keep their degraded-but-running semantics.
	RequireEnforcePosture bool
	SkipLSM               bool

	// PolicyVerifyKey, when set, makes every policy load (startup and
	// ReloadPolicy) require a valid detached ed25519 signature at
	// <policy>.sig. The policy file is read once, verified, and loaded from
	// memory; YAML policies are refused.
	PolicyVerifyKey ed25519.PublicKey
	// SignedAssignment is the standalone signed-daemon mode. It enables strict
	// artifact/ABI/posture checks and refuses Host/generation combinations before
	// side effects until their sole-store commit model is validated.
	SignedAssignment *assignment.Policy
	// EvalTimeout bounds each WASM policy evaluation; an evaluation that
	// exceeds it is denied (fail closed) and its instance replaced. Zero
	// means wasm.DefaultEvalTimeout.
	EvalTimeout time.Duration
	// WASMPoolSize configures the number of in-process WASM instances in the
	// evaluation pool. Zero preserves the default (runtime.NumCPU()); negative
	// values are rejected. Because event handling is currently serial, setting
	// 1 avoids allocating per-CPU linear memory and runtime overhead.
	WASMPoolSize int
	// IntegrityMode ("off", "audit", "enforce") and IntegrityDigests (hex
	// SHA-256 allowlist) configure the kernel content-hash exec check.
	IntegrityMode    string
	IntegrityDigests []string

	// EscapeDetect is the container escape detection mode: "off", "alert"
	// (log, count and stream matches) or "deny" (also terminate the process).
	EscapeDetect string

	// LSMRingBufferSize (bytes, 0 = default) and OnEventLoss ("log" or
	// "deny") configure the kernel event ring; see platform.Config.
	LSMRingBufferSize uint32
	OnEventLoss       string

	// OnIncompleteInput ("log", "audit" or "deny") configures the host-side
	// capture-quality gate. When a policy declares it requires complete
	// capture (policymeta.FieldBitRequireCompleteCapture) and the event is
	// missing one of the capturable fields the policy reads, "deny" fails
	// closed in enforce mode, "audit" records a would-deny, and "log" (the
	// default) only logs. This mirrors --on-event-loss but is enforced in the
	// userspace decision path against host-computed event quality: no guest
	// export can prove its own inputs were complete.
	OnIncompleteInput string

	// DefaultDeny preloads the policy's static allow rules into the kernel
	// policy map and marks the eligible domains default-deny, so the BPF
	// LSM hooks refuse (EPERM) what the policy does not allow instead of
	// allowing what they have not seen. Requires an eligible policy
	// (default_action: deny, exact eq rules on the kernel key); see
	// docs/design/kernel-default-deny.md.
	DefaultDeny bool
	// AtomicGenerations opts into experimental Linux generation activation.
	// Off by default pending supported-kernel combined VM validation.
	AtomicGenerations bool
	// SupervisedBackend explicitly opts into the experimental pinned child
	// backend. Requires PolicyVerifyKey; nil preserves the in-process default.
	SupervisedBackend *policyhost.Config
	// ExpectedAssignment is the existing embedded metadata-validation seam.
	// The caller owns verification/commit; it cannot combine with generations
	// or SignedAssignment. It does not opt into signed-daemon Host support.
	ExpectedAssignment *assignment.Policy

	// AttackGraph enables the node-side intelligence chain: MITRE
	// correlation, the per-container attack graph and blast-radius
	// metrics (see docs/design/intelligence-chain.md).
	AttackGraph bool

	// Drift enables bounded local event-type+comm rates in the streaming
	// pipeline. Host aggregates are not submitted for fleet comparison until
	// genuine workload identity and scoped collection are available (see
	// docs/design/fleet-drift.md); no server is required for local collection.
	Drift bool
	// Telemetry is an optional bounded per-activation collector. No fleet gate
	// is enabled by supplying it; activation must use ActivatePolicyTelemetry.
	// SignedAssignment seals/disables legacy telemetry until a signed attribution
	// contract exists; it cannot authorize a signed deployment's collector.
	Telemetry *telemetry.Collector
	// GenerationTelemetry is an optional bounded per-generation collector for
	// atomic generations (at most two live slots: active and retiring). It
	// cannot be combined with legacy Telemetry or signed activation modes.
	GenerationTelemetry *telemetry.GenerationCollector

	// Streaming pipeline configuration
	StreamSinks []streaming.Sink
	Labels      map[string]string

	// Advanced enforcement
	NetFilterConfig *NetFilterConfig
	SandboxProfiles []*SandboxProfile
}

// PolicyMapSyncer compiles WASM policy decisions into a kernel BPF map for fast-path enforcement.
type PolicyMapSyncer interface {
	SetRule(cgroupID uint64, eventType uint8, pattern string, action uint8, audit bool) error
	// Clear removes every decision from the kernel map. It is called after a
	// successful policy reload so the kernel never keeps enforcing decisions
	// made by the previous policy.
	Clear() error
}

// Enforcer integrates platform-specific event capture (eBPF/ETW/ESF) with
// WASM policy evaluation.
type Enforcer struct {
	platform    platform.Platform
	eventChan   chan *api.Event
	wasmRuntime *wasm.Runtime
	evaluatorMu sync.RWMutex
	// An event holds the drain barrier through cache lookup, evaluation,
	// persistence, action and reporting. Reload/close retire only drained pools.
	activationMu     sync.Mutex
	eventMu          sync.RWMutex
	closed           bool
	evaluator        Evaluator
	backend          *policyBackend
	supervisor       *policyhost.Supervisor
	signedAssignment bool
	kernelEnforce    bool
	requireLSM       bool
	lsmEnforce       bool                   // requested LSM enforcement mode, separate from loaded hook capability
	activation       nodereceipt.Activation // guarded by activationMu; committed pool only
	controllerMode   bool
	controllerPolicy nodereceipt.Manifest // guarded by activationMu
	controllerFault  atomic.Bool
	pool             *wasm.Pool
	cache            *cache.DecisionCache
	actionHandler    *ActionHandler
	logger           *logging.Logger
	metricsServer    *metrics.Server
	policyMap        PolicyMapSyncer
	// decisionMu orders persisting decisions (decision cache and kernel
	// map) against the reset on reload: persistDecision holds it shared,
	// ReloadPolicy holds it exclusively while clearing both.
	decisionMu sync.RWMutex
	// policyGen is bumped (under evaluatorMu) every time a new policy is
	// swapped in. A decision is only written to the kernel map if the policy
	// that made it is still current, so an evaluation that was in flight
	// during a reload cannot repopulate the map with a stale decision after
	// it was cleared.
	policyGen atomic.Uint64
	// cacheMisses counts actual cache-lookup misses (the same events that
	// call metrics.RecordCacheMiss). It is explicit rather than derived from
	// decision totals so early-deny paths, which never consult the cache,
	// cannot inflate it.
	cacheMisses    atomic.Uint64
	generations    *generationDispatch
	pipeline       *streaming.Pipeline
	lineageTracker *lineage.Tracker
	// intelligence is non-nil when --attack-graph is set (MITRE attack
	// graph + blast radius).
	intelligence *intelligence
	// driftCollector is non-nil when --drift is set (local host observations;
	// fleet submission requires real workload identity, not a policy hash).
	driftCollector      *drift.FingerprintCollector
	telemetry           *telemetry.Collector
	generationTelemetry *telemetry.GenerationCollector
	netFilter           *NetFilter
	sandbox             *SandboxManager
	escape              *escape.Detector
	// containerStarts dates the container of an event's cgroup for
	// policies that read container age (nil: always unknown).
	containerStarts containerStarter
	policyPath      string
	verifyKey       ed25519.PublicKey
	evalTimeout     time.Duration
	wasmPoolSize    int
	policyID        string // metrics label (see policyID()); guarded by evaluatorMu
	syncFailLog     logLimiter
	// syncHealth tracks recent kernel policy-map sync outcomes for posture
	// reporting only; the zero value is healthy. It never gates Ready().
	syncHealth   kernelSyncHealth
	auditMode    bool
	learningMode bool
	defaultDeny  bool
	// onIncompleteInput is the normalized capture-quality gate mode
	// ("log", "audit" or "deny"); empty is treated as "log".
	onIncompleteInput string
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	stopOnce          sync.Once
	processing        atomic.Bool
}

// newPlatform constructs the platform monitor. It is a variable so tests can
// substitute a fake that does not require root or kernel support.
var newPlatform = platform.New

// New creates a new enforcer instance with Phase 2 features
func New(ctx context.Context, policyPath string, opts *Options) (*Enforcer, error) {
	return newEnforcer(ctx, policyPath, opts, nil)
}

func newEnforcer(ctx context.Context, policyPath string, opts *Options, signed *controllerActivation) (*Enforcer, error) {
	effective, _, err := resolveActivationMode(policyPath, opts, signed)
	if err != nil {
		return nil, err
	}
	opts = &effective
	var supervisor *policyhost.Supervisor
	if opts.SupervisedBackend != nil {
		supervisor, err = policyhost.New(*opts.SupervisedBackend)
		if err != nil {
			return nil, fmt.Errorf("supervised backend: %w", err)
		}
	}

	port := opts.MetricsPort
	if port == 0 {
		port = 9090
	}

	// Initialize logger at the requested level (--log-level). An empty
	// level means the default; an unknown one is a configuration error
	// rather than something to silently ignore.
	logLevel := opts.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}
	if _, err := zerolog.ParseLevel(logLevel); err != nil {
		return nil, fmt.Errorf("invalid log level %q: %w", opts.LogLevel, err)
	}
	logger := logging.NewLogger(logLevel)
	logger.LogStartup(policyPath)
	if opts.AuditMode || opts.LearningMode {
		logger.LogInfo("Dry-run posture: kernel blocking and userspace termination disabled; integrity checks audit-only")
	}

	// Normalize the capture-quality gate mode once. An empty value keeps the
	// historical behavior (log-only) so existing deployments are unaffected.
	onIncompleteInput := opts.OnIncompleteInput
	if onIncompleteInput == "" {
		onIncompleteInput = "log"
	}
	switch onIncompleteInput {
	case "log", "audit", "deny":
	default:
		return nil, fmt.Errorf("invalid OnIncompleteInput %q (valid: log, audit, deny)", opts.OnIncompleteInput)
	}

	// Initialize network filter if configured. This only validates config,
	// so do it before acquiring the platform, WASM runtime, pool or pipeline
	// and a bad CIDR can't leak any of them.
	var netFilter *NetFilter
	if opts.NetFilterConfig != nil {
		nf, err := NewNetFilter(*opts.NetFilterConfig)
		if err != nil {
			return nil, fmt.Errorf("initialize net filter: %w", err)
		}
		netFilter = nf
		logger.LogInfo(fmt.Sprintf("✓ Network filter active (%d CIDRs blocked, rate limit=%d/window)",
			nf.BlocklistSize(), opts.NetFilterConfig.RateLimit))
	}

	// Verify the policy signature before acquiring any platform resource, so
	// an unsigned or tampered policy never gets as far as loading BPF.
	var verifiedPolicy []byte
	if signed != nil {
		verifiedPolicy = signed.verified.Artifact()
	} else if opts.PolicyVerifyKey != nil && supervisor == nil {
		data, err := ReadVerifiedPolicy(policyPath, opts.PolicyVerifyKey)
		if err != nil {
			return nil, fmt.Errorf("verify policy: %w", err)
		}
		verifiedPolicy = data
		logger.LogInfo("✓ Policy signature verified")
	}

	// One resolver maps cgroup ids to containers for escape detection
	// (which only applies to container cgroups) and dates containers for
	// temporal policies. The detector is built before the platform so a bad
	// mode can't leak it.
	cgroupRoot := opts.CgroupRoot
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	cgroups := container.NewCgroupResolver(cgroupRoot)
	escapeDetector, err := newEscapeDetector(opts.EscapeDetect, cgroups.IsContainer)
	if err != nil {
		return nil, err
	}
	var unixWatch []string
	if escapeDetector != nil {
		unixWatch = escape.RuntimeSockets
	}
	var backend *policyBackend
	if supervisor != nil {
		backend, err = startSupervisedBackend(ctx, supervisor, policyPath, opts.PolicyVerifyKey)
		if err != nil {
			return nil, err
		}
		// Any startup failure before ownership transfer retires/reaps our child.
		defer func() {
			if backend != nil {
				backend.close()
			}
		}()
	}

	// Initialize the platform-specific monitor (eBPF on Linux, ETW on
	// Windows, ESF on macOS).
	plat := opts.Platform
	if plat == nil {
		plat, err = newPlatform(platform.Config{
			CgroupFilter:            opts.CgroupFilter,
			CgroupRoot:              cgroupRoot,
			CgroupReconcileInterval: opts.CgroupReconcileInterval,
			LSMEnforce:              opts.LSMEnforce,
			RequireLSM:              opts.RequireLSM,
			SkipLSM:                 opts.SkipLSM,
			AuditMode:               opts.AuditMode || opts.LearningMode,

			IntegrityMode:    opts.IntegrityMode,
			IntegrityDigests: opts.IntegrityDigests,
			UnixWatch:        unixWatch,

			LSMRingBufferSize: opts.LSMRingBufferSize,
			OnEventLoss:       opts.OnEventLoss,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("initialize platform: %w", err)
	}
	logger.LogInfo(fmt.Sprintf("Loading %s platform monitor...", plat.Name()))
	if err := plat.Load(ctx); err != nil {
		plat.Close()
		return nil, fmt.Errorf("load platform: %w", err)
	}
	logger.LogInfo(fmt.Sprintf("✓ %s platform loaded", plat.Name()))

	caps := plat.Capabilities()
	// Loaded LSM hooks are not proof that their blocking toggle was enabled.
	// Require an explicit initialized status for signed default-deny claims.
	kernelBlocking := false
	if status, ok := plat.(platform.LSMBlocking); ok {
		kernelBlocking = opts.LSMEnforce && caps.LSMEnforcement && status.LSMBlocking()
	}
	// Degraded if kernel LSM enforcement was asked for but is not active
	// (RequireLSM already failed Load in that case).
	metrics.SetEBPFLoaderStatus(caps.LSMEnforcement || !opts.LSMEnforce)
	if opts.LSMEnforce && !caps.LSMEnforcement {
		// The platform already prints a startup warning in this case. Repeat
		// it through the structured logger so the degraded posture is
		// unmistakable in daemon logs even when stdout warnings are lost.
		logger.LogInfo("⚠ DEGRADED POSTURE: --lsm-enforce requested but BPF LSM is unavailable; running in observe-only mode (pass --require-lsm or --require-enforce-posture to fail closed)")
	}
	var policyMapSyncer PolicyMapSyncer
	if caps.LSMEnforcement {
		if kernelBlocking {
			logger.LogInfo("✓ LSM-BPF kernel blocking initialized")
		} else {
			logger.LogInfo("⚠ DEGRADED POSTURE: LSM-BPF hooks loaded but kernel blocking is not established; userspace-only enforcement")
		}
		if pm, ok := plat.PolicyMap().(PolicyMapSyncer); ok {
			policyMapSyncer = pm
		}
	}

	// Optional fail-closed posture: an operator who asked for kernel blocking
	// can require that it was actually established instead of silently
	// degrading. kernelBlocking already folds in opts.LSMEnforce (which is
	// false in audit/learning mode), so an explicit audit request is respected
	// and the check only fires when enforcement was genuinely requested.
	if opts.RequireEnforcePosture && opts.LSMEnforce && !kernelBlocking {
		plat.Close()
		return nil, errors.New("--require-enforce-posture was requested but kernel LSM blocking was not established " +
			"(BPF LSM unavailable or enforce toggle not set); refusing to start in a degraded posture")
	}

	// Supervised readiness includes child-observed metadata and precedes any
	// kernel preparation. This branch never constructs a parent WASM runtime.
	if supervisor == nil {
		// Create WASM runtime with compilation cache
		poolSize := effectiveWASMPoolSize(opts.WASMPoolSize)
		logger.LogInfo(fmt.Sprintf("Creating WASM runtime (pool size: %d)...", poolSize))
		wasmRuntime, err := wasm.NewRuntime(ctx, wasm.RuntimeConfig{
			CacheDir: wasm.DefaultCacheDir(),
			PoolSize: poolSize,
		})
		if err != nil {
			plat.Close()
			return nil, fmt.Errorf("create WASM runtime: %w", err)
		}
		logger.LogInfo("✓ WASM runtime created (compilation cache enabled)")

		// Load policy (supports both .wasm and .yaml/.yml)
		pid := policyID(policyPath)
		logger.LogInfo(fmt.Sprintf("Loading policy from: %s", policyPath))
		if verifiedPolicy != nil {
			if err := wasmRuntime.LoadPolicyBytes(ctx, verifiedPolicy); err != nil {
				wasmRuntime.Close(ctx)
				plat.Close()
				return nil, fmt.Errorf("load policy: %w", err)
			}
		} else if wasm.IsYAMLPolicy(policyPath) {
			logger.LogInfo("Detected YAML policy, compiling...")
			if err := wasmRuntime.LoadPolicyFromYAML(ctx, policyPath); err != nil {
				metrics.RecordPolicyLoad(pid, err)
				wasmRuntime.Close(ctx)
				plat.Close()
				return nil, fmt.Errorf("load YAML policy: %w", err)
			}
		} else {
			if err := wasmRuntime.LoadPolicy(ctx, policyPath); err != nil {
				metrics.RecordPolicyLoad(pid, err)
				wasmRuntime.Close(ctx)
				plat.Close()
				return nil, fmt.Errorf("load policy: %w", err)
			}
		}
		logger.LogInfo("✓ Policy loaded")

		backend, err = inProcessBackend(ctx, wasmRuntime, opts.EvalTimeout, poolSize)
		metrics.RecordPolicyLoad(pid, err)
		if err != nil {
			plat.Close()
			return nil, fmt.Errorf("create policy pool: %w", err)
		}
	}
	evaluator := backend.evaluator
	pid := policyID(policyPath)

	// Initialize decision cache (10k entries, 5min TTL)
	decisionCache := cache.NewDecisionCache(10000, 5*time.Minute)
	setCacheDependencies(decisionCache, evaluator)
	logger.LogInfo("✓ Decision cache initialized (10k-entry LRU, 5min TTL)")

	// Initialize action handler
	actionHandler := NewActionHandler(opts.AuditMode)

	// Initialize metrics server
	metricsServer := metrics.NewServer(port)
	if opts.MetricsBindAddress != "" {
		metricsServer = metrics.NewServerAddress(net.JoinHostPort(opts.MetricsBindAddress, strconv.Itoa(port)))
	}
	metrics.SetPolicyInfo(policyPath, version.Version)
	logger.LogInfo(fmt.Sprintf("✓ Metrics server initialized on :%d", port))

	// Initialize process lineage tracker
	tracker := lineage.NewTracker(lineage.TrackerConfig{})

	// Initialize streaming pipeline if sinks configured
	var pipeline *streaming.Pipeline
	var intel *intelligence
	var driftCollector *drift.FingerprintCollector
	if len(opts.StreamSinks) > 0 || opts.AttackGraph || opts.Drift {
		enrichers := []streaming.Enricher{lineage.NewEnricher(tracker)}
		if escapeDetector != nil {
			enrichers = append(enrichers, escapeDetector)
		}
		if opts.AttackGraph {
			var intelEnrichers []streaming.Enricher
			intel, intelEnrichers = newIntelligence()
			enrichers = append(enrichers, intelEnrichers...)
		}
		if opts.Drift {
			var driftEnricher streaming.Enricher
			driftCollector, driftEnricher = newDriftCollector()
			enrichers = append(enrichers, driftEnricher)
		}
		pipeline = streaming.NewPipeline(streaming.PipelineConfig{
			Sinks:     opts.StreamSinks,
			Labels:    opts.Labels,
			Enrichers: enrichers,
		})
		logger.LogInfo(fmt.Sprintf("✓ Streaming pipeline active (%d sinks)", len(opts.StreamSinks)))
		if intel != nil {
			logger.LogInfo("✓ Attack graph active (MITRE correlation, blast radius)")
		}
		if driftCollector != nil {
			logger.LogInfo("✓ Drift fingerprinting active (local collection only; fleet submission withheld pending workload identity)")
		}
	}

	// Initialize sandbox manager
	sandboxProfiles := opts.SandboxProfiles
	if sandboxProfiles == nil {
		sandboxProfiles = DefaultProfiles()
	}
	sandboxMgr := NewSandboxManager(sandboxProfiles...)
	logger.LogInfo(fmt.Sprintf("✓ Sandbox manager active (%d profiles)", len(sandboxMgr.ListProfiles())))

	ctx, cancel := context.WithCancel(ctx)

	e := &Enforcer{
		platform:            plat,
		wasmRuntime:         backend.runtime,
		evaluator:           evaluator,
		pool:                backend.pool,
		backend:             backend,
		supervisor:          supervisor,
		signedAssignment:    opts.ExpectedAssignment != nil,
		kernelEnforce:       kernelBlocking,
		requireLSM:          opts.RequireLSM,
		lsmEnforce:          opts.LSMEnforce,
		cache:               decisionCache,
		actionHandler:       actionHandler,
		logger:              logger,
		metricsServer:       metricsServer,
		policyMap:           policyMapSyncer,
		pipeline:            pipeline,
		lineageTracker:      tracker,
		intelligence:        intel,
		driftCollector:      driftCollector,
		telemetry:           opts.Telemetry,
		generationTelemetry: opts.GenerationTelemetry,
		netFilter:           netFilter,
		sandbox:             sandboxMgr,
		escape:              escapeDetector,
		containerStarts:     cgroups,
		policyPath:          policyPath,
		verifyKey:           append(ed25519.PublicKey(nil), opts.PolicyVerifyKey...),
		policyID:            pid,
		evalTimeout:         opts.EvalTimeout,
		wasmPoolSize:        opts.WASMPoolSize,
		auditMode:           opts.AuditMode,
		learningMode:        opts.LearningMode,
		defaultDeny:         opts.DefaultDeny,
		onIncompleteInput:   onIncompleteInput,
		ctx:                 ctx,
		cancel:              cancel,
	}
	backend = nil // e now owns the complete backend lifetime
	e.controllerMode = signed != nil
	if signed != nil {
		if err := checkControllerPublication(evaluator, signed.manifest); err != nil {
			_ = e.Close()
			return nil, err
		}
	}
	if opts.ExpectedAssignment != nil {
		if opts.SignedAssignment != nil && opts.SignedAssignment.Posture.Mode == "enforce" && !caps.Enforcement {
			_ = e.Close()
			return nil, fmt.Errorf("%w: platform enforcement unavailable", assignment.ErrCompatibility)
		}
		if opts.SignedAssignment != nil && opts.SignedAssignment.Posture.RequireDefaultDeny && !opts.RequireLSM {
			_ = e.Close()
			return nil, fmt.Errorf("%w: signed required default-deny needs --require-lsm", assignment.ErrCompatibility)
		}
		if err := e.checkAssignment(e.evaluator, *opts.ExpectedAssignment); err != nil {
			_ = e.Close()
			return nil, err
		}
	}

	// Readiness reporting also refreshes the kernel-sync posture gauge, but the
	// verdict is unchanged: a degraded kernel fast path never makes the daemon
	// unready (observability only).
	metricsServer.SetReadinessCheck(func() error {
		err := e.Ready()
		metrics.SetKernelSyncHealthy(e.KernelSyncHealthy())
		return err
	})

	// Preload the kernel default-deny domains from the policy's static
	// rules. No events flow yet; decisionMu is uncontended but held for
	// symmetry with the reload path.
	var activationErr error
	if opts.AtomicGenerations {
		gp, ok := plat.(platform.GenerationPlatform)
		if !ok {
			activationErr = errors.New("platform lacks atomic generation dispatch")
		} else {
			activationErr = e.enableGenerations(gp)
		}
	} else {
		e.decisionMu.Lock()
		activationErr = e.applyDefaultDeny(evaluator)
		e.decisionMu.Unlock()
	}
	if activationErr != nil {
		e.Close()
		return nil, fmt.Errorf("activate kernel default-deny: %w", activationErr)
	}
	e.activation = e.captureActivation()
	if signed != nil {
		if err := signed.commit(); err != nil {
			_ = e.Close()
			return nil, err
		}
		e.setControllerActivation(signed.manifest)
	}

	return e, nil
}

// Start begins processing events
func (e *Enforcer) Start() error {
	// Start metrics server
	if err := e.metricsServer.Start(); err != nil {
		return fmt.Errorf("start metrics server: %w", err)
	}

	// Start platform event capture, delivering into our channel.
	e.eventChan = make(chan *api.Event, 1024)
	if err := e.platform.Start(e.ctx, e.eventChan); err != nil {
		return fmt.Errorf("start platform: %w", err)
	}

	// Start event processing
	e.wg.Add(1)
	go e.eventLoop()
	if e.generations != nil {
		e.activationMu.Lock()
		err := e.finishGeneration()
		e.activationMu.Unlock()
		if err != nil {
			return fmt.Errorf("initial generation drain: %w", err)
		}
	}

	if _, ok := e.policyMap.(policyMapCounter); ok {
		e.wg.Add(1)
		go e.mapEntriesLoop(mapEntriesInterval)
	}

	if e.intelligence != nil {
		e.wg.Add(1)
		go e.attackGraphMetricsLoop(attackGraphMetricsInterval)
	}
	e.startStateMaintenance()

	e.logger.LogInfo("Enforcer started, processing events...")
	return nil
}

// eventLoop consumes events delivered by the platform monitor and evaluates
// them with the WASM policy.
func (e *Enforcer) eventLoop() {
	defer e.wg.Done()
	e.processing.Store(true)
	defer e.processing.Store(false)

	for {
		select {
		case <-e.ctx.Done():
			return
		case event, ok := <-e.eventChan:
			if !ok {
				return
			}
			if event.DispatchBarrier != nil {
				close(event.DispatchBarrier)
				continue
			}
			e.handleEvent(event)
		}
	}
}

// captureQualityGate is the HOST-ENFORCED input-quality gate. It compares the
// capturable fields a policy declared it requires (a worker observation carried
// on fields_read) against the quality mask derived from kernel telemetry on
// the raw event. The declaration can only name inputs to verify; the host, and
// only the host, decides whether they were actually captured well. No guest
// export, module metadata or worker claim can prove input completeness here.
//
// It returns a replacement verdict when the gate fires, or logOnly when the
// configured mode is "log" (the issue is logged but evaluation proceeds).
// A policy with no declaration returns no verdict and no issue, preserving the
// behavior of every existing policy.
func (e *Enforcer) captureQualityGate(event *api.Event, evaluator policymeta.Source) (verdict *api.ActionResult, logOnly bool) {
	required := policymeta.RequiredCaptureFields(evaluator.FieldsRead(event.GetType()))
	if required == 0 {
		return nil, false
	}
	incomplete := policymeta.IncompleteCaptureFields(event)
	missing := required & incomplete
	if missing == 0 {
		return nil, false
	}

	mode := e.onIncompleteInput
	if mode == "" {
		mode = "log"
	}
	reason := fmt.Sprintf("incomplete input capture: policy requires complete %s",
		strings.Join(policymeta.CaptureFieldNames(missing), ", "))
	if mode == "log" {
		return nil, true
	}
	result := &api.ActionResult{
		Action:    api.ActionDeny,
		Reason:    reason,
		Timestamp: time.Now(),
		// "audit" is a would-deny: recorded but never enforced. "deny" in a
		// global audit/learning dry-run is downgraded by ActionHandler.Enforce.
		Audit: mode == "audit",
	}
	return result, false
}

// handleEvent processes a single event with caching and metrics
func (e *Enforcer) handleEvent(event *api.Event) {
	defer event.GenerationContext.Complete()
	e.eventMu.RLock()
	defer e.eventMu.RUnlock()
	if e.closed {
		return
	}
	decisionCache := e.cache
	var captured *evaluationGeneration
	if e.generations != nil {
		captured = e.eventGeneration(event)
		if captured == nil {
			return
		}
		// Direct/internal dispatch may acquire its lease here rather than in
		// the platform. Completion is idempotent for pre-captured events.
		defer event.GenerationContext.Complete()
		decisionCache = captured.cache
		if err := generationvm.Checkpoint(e.ctx, "event", captured.id, event); err != nil {
			return
		}
	}
	metrics.RecordEventProcessed(event.GetType().String())
	if e.checkEscape(event) {
		return
	}
	if e.handleKernelVerdict(event) {
		return
	}

	// Record process exec in lineage tracker
	if event.GetType() == api.EventTypeProcess {
		filename := event.Filename
		if event.Process != nil {
			filename = event.Process.Filename
		}
		e.lineageTracker.RecordExec(event.PID, event.PPID, event.UID, event.GID, event.Comm, filename)
	}

	// Network filter: check blocklist and rate limit before policy eval
	if e.netFilter != nil && event.GetType() == api.EventTypeNetwork {
		remoteAddr := ""
		if event.Network != nil {
			remoteAddr = event.Network.RemoteAddr
		}
		if remoteAddr != "" && e.netFilter.IsBlocked(remoteAddr) {
			result := &api.ActionResult{
				Action:    api.ActionDeny,
				Reason:    fmt.Sprintf("network blocked: %s in CIDR blocklist", remoteAddr),
				Timestamp: time.Now(),
				// Learning mode records a would-deny but never kills.
				Audit: e.learningMode,
			}
			_ = e.actionHandler.Enforce(e.ctx, event, result)
			e.reportOutcome(event, result, nil)
			e.logger.LogEvent(event, result)
			metrics.RecordEvent(result.Action.String())
			if e.pipeline != nil {
				e.pipeline.Emit(event, result)
			}
			return
		}
		if e.netFilter.CheckRateLimit(event.PID) {
			result := &api.ActionResult{
				Action:    api.ActionDeny,
				Reason:    fmt.Sprintf("rate limit exceeded for pid %d", event.PID),
				Timestamp: time.Now(),
				// Learning mode records a would-deny but never kills.
				Audit: e.learningMode,
			}
			_ = e.actionHandler.Enforce(e.ctx, event, result)
			e.reportOutcome(event, result, nil)
			e.logger.LogEvent(event, result)
			metrics.RecordEvent(result.Action.String())
			if e.pipeline != nil {
				e.pipeline.Emit(event, result)
			}
			return
		}
	}

	// Sandbox violation check: if a sandboxed process attempts a restricted action
	if e.sandbox != nil {
		action := eventTypeToSandboxAction(event)
		if action != "" {
			if reason := e.sandbox.CheckViolation(event.PID, action); reason != "" {
				result := &api.ActionResult{
					Action:    api.ActionDeny,
					Reason:    reason,
					Timestamp: time.Now(),
					// Learning mode records a would-deny but never kills.
					Audit: e.learningMode,
				}
				_ = e.actionHandler.Enforce(e.ctx, event, result)
				e.reportOutcome(event, result, nil)
				e.logger.LogEvent(event, result)
				metrics.RecordEvent(result.Action.String())
				if e.pipeline != nil {
					e.pipeline.Emit(event, result)
				}
				return
			}
		}
	}

	// Learning mode: allow everything but still emit to pipeline for recording
	if e.learningMode {
		result := &api.ActionResult{
			Action:    api.ActionAllow,
			Reason:    "learning mode",
			Timestamp: time.Now(),
		}
		// Count the event in stats; an allow never kills or blocks anything.
		_ = e.actionHandler.Enforce(e.ctx, event, result)
		e.logger.LogEvent(event, result)
		metrics.RecordEvent(result.Action.String())
		if e.pipeline != nil {
			e.pipeline.Emit(event, result)
		}
		return
	}

	// Capture evaluator and generation together before consulting their cache.
	// A terminal supervised child must not keep serving earlier cached allows.
	e.evaluatorMu.RLock()
	evaluator := e.evaluator
	gen := e.policyGen.Load()
	pid := e.policyID
	e.evaluatorMu.RUnlock()
	if captured != nil {
		evaluator, gen, pid = captured.evaluator, captured.id, captured.policyID
	}

	// HOST-ENFORCED capture-quality gate. It runs before the decision cache and
	// before evaluation: an event missing a field the policy declared required
	// must never be evaluated against empty values nor reuse a cached verdict.
	// Completeness comes from the raw event only; the declaration only selects
	// which inputs to check. A gate verdict is event-specific and is therefore
	// never persisted to the cache or the kernel policy map.
	if verdict, logOnly := e.captureQualityGate(event, evaluator); verdict != nil {
		_ = e.actionHandler.Enforce(e.ctx, event, verdict)
		e.reportOutcome(event, verdict, nil)
		e.logger.LogEvent(event, verdict)
		metrics.RecordEvent(verdict.Action.String())
		metrics.RecordLatency(0)
		if e.pipeline != nil {
			e.pipeline.Emit(event, verdict)
		}
		return
	} else if logOnly {
		e.logger.LogInfo("incomplete input capture (on-incomplete-input=log): " +
			strings.Join(policymeta.CaptureFieldNames(
				policymeta.RequiredCaptureFields(evaluator.FieldsRead(event.GetType()))&
					policymeta.IncompleteCaptureFields(event)), ", "))
	}

	cacheUsable := true
	if host, ok := evaluator.(*hostEvaluator); ok {
		cacheUsable = host.Alive()
	}
	var cachedResult *api.ActionResult
	var cacheHit bool
	if cacheUsable {
		cachedResult, cacheHit = decisionCache.Get(event)
	}
	if result := cachedResult; cacheHit {
		metrics.RecordCacheHit()
		_ = e.actionHandler.Enforce(e.ctx, event, result)
		e.logger.LogEvent(event, result)
		metrics.RecordEvent(result.Action.String())
		metrics.RecordLatency(float64(result.Latency.Microseconds()))
		e.reportOutcome(event, result, nil)
		if e.pipeline != nil {
			e.pipeline.Emit(event, result)
		}
		return
	}

	metrics.RecordCacheMiss()
	e.cacheMisses.Add(1)

	if evaluator.ReadsContainerAge(event.GetType()) {
		e.annotateContainerStart(event)
	}

	evalStart := time.Now()
	result, err := evaluator.Evaluate(e.ctx, event)
	metrics.RecordWASMExec(pid, time.Since(evalStart).Seconds(), err, errors.Is(err, wasm.ErrEvaluationTimeout))
	if err != nil {
		e.logger.LogError(err, "policy evaluation failed")
		metrics.RecordProcessingError()
		// Fail closed - deny on error
		result = &api.ActionResult{
			Action:    api.ActionDeny,
			Reason:    fmt.Sprintf("Evaluation error: %v", err),
			Timestamp: time.Now(),
			Cached:    false,
			Latency:   0,
		}
	} else {
		// Only persist real policy decisions. An error-derived deny is
		// transient and must not outlive this event, otherwise a single
		// failed evaluation would keep denying until the cache TTL expires
		// (or indefinitely in the kernel policy map).
		e.persistDecision(event, result, gen, evaluator)
	}

	// Enforce the decision
	_ = e.actionHandler.Enforce(e.ctx, event, result)
	e.recordEventTelemetry(event, result, err)

	// Log the event
	e.logger.LogEvent(event, result)
	if result.Action == api.ActionDeny && !result.Audit {
		e.logger.LogDenial(event, result)
	}

	// Record metrics
	metrics.RecordEvent(result.Action.String())
	metrics.RecordLatency(float64(result.Latency.Microseconds()))
	if result.Audit {
		metrics.RecordAuditDenied()
	}

	// Emit to streaming pipeline
	if e.pipeline != nil {
		e.pipeline.Emit(event, result)
	}

	// Update cache size metric
	cacheStats := decisionCache.Stats()
	metrics.UpdateCacheSize(cacheStats.Size)
}

// policyID is the policy_id metrics label for a policy file: its base name.
func policyID(path string) string {
	if path == "" {
		return "unknown"
	}
	return filepath.Base(path)
}

// attackGraphMetricsLoop periodically exports the attack-graph summary and
// blast-radius gauges while the enforcer runs.
func (e *Enforcer) attackGraphMetricsLoop(interval time.Duration) {
	defer e.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-t.C:
			if e.intelligence != nil {
				e.intelligence.publishMetrics()
			}
		}
	}
}

// persistDecision stores a policy decision in the decision cache and, when
// sound, the kernel policy map. Nothing is stored if the policy that made the
// decision (generation gen) has been replaced by a reload in the meantime,
// since the reload has already reset both.
func (e *Enforcer) persistDecision(event *api.Event, result *api.ActionResult, gen uint64, evaluator policymeta.Source) {
	e.decisionMu.RLock()
	defer e.decisionMu.RUnlock()
	if e.policyGen.Load() != gen {
		return
	}
	if host, ok := evaluator.(*hostEvaluator); ok && !host.Alive() {
		return // the final request/CPU budget must not yield a renewable cache
	}
	decisionCache := e.cache
	if e.generations != nil {
		e.generations.mu.Lock()
		state := e.generations.states[gen]
		e.generations.mu.Unlock()
		if state == nil {
			return
		}
		decisionCache = state.cache
	}
	decisionCache.Put(event, result)

	// Compile decision into BPF policy map for kernel fast-path.
	//
	// LSM-origin events are normally recorded, never re-synced: the kernel
	// already reached its verdict from a policy snapshot, and writing a fresh
	// decision back could apply it to events from a different generation.
	// Bind, listen, mount and ptrace are deliberate exceptions. Each looks up
	// an exact key (bind: {cgroup, family, addr, port, EVENT_TYPE_BIND};
	// listen: {cgroup, family, port, EVENT_TYPE_LISTEN} — no address;
	// mount: {cgroup, fstype, EVENT_TYPE_MOUNT}; ptrace: {TARGET cgroup, comm,
	// EVENT_TYPE_PTRACE}) and, on a miss, emits this event and returns 0. So
	// the kernel has *already accepted* the operation and there is no in-flight
	// operation left to re-decide. Userspace evaluates the complete event and
	// the write goes back under that very same exact key, so no other operation
	// is affected. All are dynamic-only (no default-deny domain): a miss stays
	// an allow until a DENY is explicitly installed, so no allowlist completeness
	// is claimed. A mount DENY is coarse (it blocks every mount of that fstype
	// in the cgroup; source/target are not in the key) and a ptrace DENY is
	// scoped to the target's cgroup; soundness is enforced in
	// decisionDeterminedByKernelKey. Audit downgrade is folded in by
	// syncDecision.
	lsmMissWriteback := event.LSMEvent && !event.KernelDenied &&
		((event.GetType() == api.EventTypeNetwork &&
			(event.Hook == "bind" || event.Hook == "listen")) ||
			(event.GetType() == api.EventTypeFile && event.Hook == "mount") ||
			(event.GetType() == api.EventTypeProcess && event.Hook == "ptrace"))
	if e.policyMap != nil && (!event.LSMEvent || lsmMissWriteback) &&
		(e.supervisor == nil || evaluator.LinuxKernelCacheEligible(event.GetType())) {
		// Failures are counted and rate-limit logged inside; the event
		// itself is already enforced in userspace.
		_ = e.syncToPolicyMap(event, result, gen, evaluator.FieldsRead(event.GetType()))
	}
}

// containerStarter dates the container a cgroup belongs to
// (container.CgroupResolver).
type containerStarter interface {
	ContainerStart(cgroupID uint64) (time.Time, bool)
}

// annotateContainerStart sets event.ContainerStart from the event's cgroup,
// so the policy host can send the container age. It is only called for
// policies that read the age; an undeterminable start stays zero, which a
// temporal rule treats as outside its window (fail closed).
func (e *Enforcer) annotateContainerStart(event *api.Event) {
	if e.containerStarts == nil || event.CgroupID == 0 || !event.ContainerStart.IsZero() {
		return
	}
	if start, ok := e.containerStarts.ContainerStart(event.CgroupID); ok {
		event.ContainerStart = start
	}
}

// setCacheDependencies installs what the policy's decisions depend on beyond
// the event fields into the decision cache: whether they read the PID, and
// whether they read time (temporal policies), which keeps them out of the
// cache altogether.
func setCacheDependencies(c *cache.DecisionCache, evaluator policymeta.Source) {
	c.SetPIDRelevant(pidRelevance(evaluator))
	c.SetTimeDependent(func(t api.EventType) bool {
		// Preserve legacy semantics, while Host's effective methods refuse
		// untrusted declarations (including finite raw fields).
		if _, supervised := evaluator.(*hostEvaluator); supervised {
			return !evaluator.DecisionCacheEligible(t)
		}
		return evaluator.TimeDependent(t)
	})
}

// pidRelevance derives the decision cache's PID rule from the policy's
// fields-read declaration: the PID is only left out of cache keys for event
// types whose policy has declared it never reads the PID.
func pidRelevance(evaluator policymeta.Source) func(api.EventType) bool {
	return func(t api.EventType) bool {
		return evaluator.FieldsRead(t)&compiler.FieldBitPID != 0
	}
}

// NetFilter returns the enforcer's network filter (nil if not configured).
func (e *Enforcer) NetFilter() *NetFilter { return e.netFilter }

// Sandbox returns the enforcer's sandbox manager.
func (e *Enforcer) Sandbox() *SandboxManager { return e.sandbox }

func eventTypeToSandboxAction(event *api.Event) string {
	switch event.GetType() {
	case api.EventTypeNetwork:
		return "network"
	case api.EventTypeFile:
		return "write"
	default:
		return ""
	}
}

// Stop stops the enforcer
func (e *Enforcer) Stop() {
	e.logger.LogInfo("Stopping enforcer...")
	e.stopProcessing()
	e.logger.LogInfo("✓ Enforcer stopped")
}

// Cancel before acquiring activationMu: an activation may hold it while waiting
// for a reader fence, host I/O, or an old work lease. Stop only readers/workers;
// the backend and kernel maps/hooks remain owned until Close drains eventMu.
// Once also serializes concurrent Stop/Close queue draining and platform access.
func (e *Enforcer) stopProcessing() {
	e.stopOnce.Do(func() {
		if e.cancel != nil {
			e.cancel()
		}
		if e.platform != nil {
			_ = e.platform.Stop()
		}
		e.wg.Wait()
		e.releaseQueuedGenerationEvents()
	})
}

// Close cleans up resources
func (e *Enforcer) Close() error {
	e.stopProcessing()
	e.activationMu.Lock()
	defer e.activationMu.Unlock()
	e.eventMu.Lock()
	defer e.eventMu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.telemetry != nil {
		e.telemetry.Seal()
	}
	e.logger.LogShutdown()

	// Flush and close the streaming pipeline
	if e.pipeline != nil {
		_ = e.pipeline.Close()
	}

	// Stop metrics server
	if e.metricsServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = e.metricsServer.Stop(ctx)
	}

	// Clean up enforcer resources
	e.evaluatorMu.Lock()
	backend := e.ownedBackend()
	e.evaluatorMu.Unlock()

	backend.close()
	if e.generations != nil {
		for _, state := range e.generations.states {
			closeEvaluationGeneration(state)
		}
	}
	if e.platform != nil {
		e.platform.Close()
		e.platform = nil
	}

	e.logger.LogInfo("✓ Resources cleaned up")
	return nil
}
