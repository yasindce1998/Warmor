package enforcer

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/kernelmap"
	"github.com/yasindce1998/warmor/internal/metrics"
	"github.com/yasindce1998/warmor/internal/wasm"
	"github.com/yasindce1998/warmor/pkg/api"
)

// kernelKeyFielder is implemented by policy maps to report which event fields
// (compiler field names, e.g. "path", "remote_addr") their kernel key for an
// event type covers. A syncer that does not implement it never receives
// decisions, since nothing can be proven about its keys.
type kernelKeyFielder interface {
	KernelKeyFields(t api.EventType) []string
}

// hookKernelKeyFielder is the stronger form implemented by maps whose kernel
// key depends on the LSM hook as well as the event type. On Linux, bind,
// listen and connect share event type network but use different policy_map
// domains (EVENT_TYPE_BIND, EVENT_TYPE_LISTEN vs EVENT_TYPE_NETWORK); a bind
// decision may only be written under the bind key (Hook=="bind") and a listen
// decision only under the port-only listen key (Hook=="listen"); mount is a
// file-kind event keyed only by filesystem type (Hook=="mount"), while plain
// file_open has no exact key. Maps that implement this interface are always
// queried through it, so a hook without an exact key (e.g. connect_unix,
// file_open) never receives a decision.
type hookKernelKeyFielder interface {
	KernelKeyFieldsForEvent(event *api.Event) []string
}

// decisionDeterminedByKernelKey reports whether a decision of a policy that
// reads fieldsRead for event depends only on fields the kernel key of pm
// covers. The event (not just its type) is required because a Linux bind
// decision is only kernel-matchable when Hook=="bind".
func decisionDeterminedByKernelKey(pm PolicyMapSyncer, event *api.Event, fieldsRead uint32) bool {
	if event == nil || fieldsRead == wasm.FieldsUnknown {
		return false
	}
	if fieldsRead&wasm.TemporalFields != 0 {
		// No kernel key holds the clock or container age: the kernel
		// would keep applying the decision after its window changed.
		return false
	}
	var keyFields []string
	switch kf := pm.(type) {
	case hookKernelKeyFielder:
		keyFields = kf.KernelKeyFieldsForEvent(event)
	case kernelKeyFielder:
		keyFields = kf.KernelKeyFields(event.GetType())
	default:
		return false
	}
	if len(keyFields) == 0 {
		return false
	}
	keyMask := compiler.FieldMask(keyFields...)
	if keyMask == compiler.FieldsUnknown {
		// A reported key field with no compiler bit (mount's "fstype" is hook
		// metadata, not a policy-declarable field) must NOT be read as "covers
		// everything": compiler.FieldMask maps an unknown name to
		// FieldsUnknown, which would otherwise make every decision look
		// key-determined. Such a key can only discharge an empty field set, so
		// only a decision that reads no policy field is sound to sync. Mount's
		// source and target live only in the event aux and are never in the
		// key, so a decision depending on them (or uid, comm, time, ...) must
		// stay userspace-only.
		return fieldsRead == 0
	}
	return fieldsRead&^keyMask == 0
}

// policyMapCounter is implemented by policy maps that can report their size
// (Linux PolicyMapManager.Stats).
type policyMapCounter interface {
	Stats() (int, error)
}

// mapEntriesInterval is how often warmor_ebpf_map_entries is refreshed;
// counting iterates the whole map, so it is not done per event.
const mapEntriesInterval = 15 * time.Second

// updateMapEntries refreshes warmor_ebpf_map_entries{map_name="policy_map"}.
func (e *Enforcer) updateMapEntries() {
	pc, ok := e.policyMap.(policyMapCounter)
	if !ok {
		return
	}
	if n, err := pc.Stats(); err == nil {
		metrics.SetMapEntries("policy_map", n)
	}
}

func (e *Enforcer) mapEntriesLoop(interval time.Duration) {
	defer e.wg.Done()
	e.updateMapEntries()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-t.C:
			e.updateMapEntries()
		}
	}
}

// endpointPolicyMapSyncer is implemented by policy maps whose kernel programs
// key network rules on the binary address+port rather than a string (the
// Linux LSM connect hook hashes the raw sockaddr). Port is in host order.
type endpointPolicyMapSyncer interface {
	SetEndpointRule(cgroupID uint64, eventType uint8, addr string, port uint16, action uint8, audit bool) error
}

// eventPolicyMapSyncer is implemented by policy maps whose kernel keys need
// more of the event than a pattern string (on Windows, network rules are
// keyed on the connecting image as well as the endpoint, so a decision made
// for one executable never applies to another). It takes precedence over
// SetRule/SetEndpointRule.
type eventPolicyMapSyncer interface {
	SyncEvent(event *api.Event, action uint8, audit bool) error
}

// syncToPolicyMap compiles a decision into the kernel policy map. The syncer
// owns the kernel-side key: it refuses rules its BPF programs cannot match
// exactly (on Linux, file rules, since lsm/file_open only sees the dentry
// basename and a basename rule would hit every same-named file), so a cached
// decision never applies to events userspace did not evaluate.
//
// gen is the policy generation that produced result; the write is dropped if
// a reload has replaced that policy since.
//
// fieldsRead is the policy's declared fields-read mask for the event type
// (wasm.PolicyEvaluator.FieldsRead). The kernel applies a synced decision to
// every event with the same kernel key, so a decision is only synced when
// it is fully determined by that key: every field the policy reads must be
// part of it (see kernelKeyFielder). A decision that depends on, say, uid
// or comm would otherwise be enforced for other users or binaries. Policies
// that declare nothing are never synced.
//
// Callers hold decisionMu (shared); see persistDecision.
func (e *Enforcer) syncToPolicyMap(event *api.Event, result *api.ActionResult, gen uint64, fieldsRead uint32) error {
	err := e.syncDecision(event, result, gen, fieldsRead)
	e.recordSync(event, err)
	return err
}

var (
	// errStaleDecision: the policy that made the decision was replaced.
	errStaleDecision = errors.New("decision made by a replaced policy")
	// errNotKeyDetermined: the decision depends on fields the kernel key
	// does not cover (or the policy did not declare what it reads).
	errNotKeyDetermined = errors.New("decision not determined by the kernel key")
)

// Bounds for the kernel fast-path posture. The window keeps a single old
// failure from degrading the posture forever; the thresholds keep it from
// flapping on a transient blip.
const (
	kernelSyncWindow           = 32
	kernelSyncFailureThreshold = 8 // degrade only when the window holds > 8 failures
	kernelSyncRecoveryStreak   = 4 // require 4 consecutive successes to recover
)

// kernelSyncHealth tracks recent kernel policy-map sync outcomes for posture
// reporting. It is observability-only: Enforcer.Ready() deliberately does not
// consult it, so a degrading fast path never makes the daemon unready. The zero
// value is healthy, so an enforcer that has never synced reports health.
type kernelSyncHealth struct {
	mu       sync.Mutex
	outcomes [kernelSyncWindow]bool // ring buffer; true means a failure
	next     int
	filled   int
	failures int
	goodRun  int
	degraded bool
}

// record folds in one sync outcome and returns the resulting posture.
func (h *kernelSyncHealth) record(success bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.filled < kernelSyncWindow {
		h.filled++
	} else if h.outcomes[h.next] {
		h.failures--
	}
	h.outcomes[h.next] = !success
	if !success {
		h.failures++
	}
	h.next = (h.next + 1) % kernelSyncWindow

	if success {
		h.goodRun++
	} else {
		h.goodRun = 0
	}

	// Hysteresis: a single failure (or a lone success) cannot flip the
	// posture. We degrade only past the failure threshold and recover only
	// after a streak of successes, then start a fresh window so one failure
	// after recovery does not immediately degrade again.
	switch {
	case h.goodRun >= kernelSyncRecoveryStreak:
		h.outcomes = [kernelSyncWindow]bool{}
		h.next, h.filled, h.failures, h.goodRun, h.degraded = 0, 0, 0, 0, false
	case h.failures > kernelSyncFailureThreshold:
		h.degraded = true
	}
	return !h.degraded
}

func (h *kernelSyncHealth) healthy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.degraded
}

// stats is a test-only view of the recent failure count and posture.
func (h *kernelSyncHealth) stats() (failures int, healthy bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failures, !h.degraded
}

// kernelSyncFailureReason maps a sync error to the bounded reason set exported
// by internal/metrics. It never returns a raw error string: label cardinality
// must stay fixed even as new error text appears in the kernel layer.
func kernelSyncFailureReason(err error) string {
	switch {
	case err == nil:
		return metrics.SyncReasonUnknown // callers only pass failures
	case errors.Is(err, errStaleDecision), errors.Is(err, kernelmap.ErrStaleGeneration):
		return metrics.SyncReasonGenerationStale
	case errors.Is(err, errNotKeyDetermined), errors.Is(err, kernelmap.ErrNotKernelMatchable):
		return metrics.SyncReasonInvalidKey
	case errors.Is(err, syscall.E2BIG), errors.Is(err, syscall.ENOSPC):
		return metrics.SyncReasonMapFull
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return metrics.SyncReasonVerifierReject
	default:
		return metrics.SyncReasonUnknown
	}
}

// recordKernelSyncOutcome updates the posture and publishes it. The platform
// sink, when present, mirrors the signal for readiness reporting; it does not
// change the platform's Ready() verdict.
func (e *Enforcer) recordKernelSyncOutcome(success bool) {
	healthy := e.syncHealth.record(success)
	metrics.SetKernelSyncHealthy(healthy)
	if sink, ok := e.platform.(interface{ SetKernelSyncHealthy(bool) }); ok {
		sink.SetKernelSyncHealthy(healthy)
	}
}

// recordKernelSyncFailure counts one decision that did not reach the kernel
// fast path under a bounded reason and updates the posture.
func (e *Enforcer) recordKernelSyncFailure(err error) {
	metrics.RecordKernelSyncFailure(kernelSyncFailureReason(err))
	e.recordKernelSyncOutcome(false)
}

// KernelSyncHealthy reports whether recent kernel policy-map syncs are below
// the degraded threshold. It is an observability signal only: Ready() does not
// consult it, so kernel fast-path degradation never makes the daemon unready.
func (e *Enforcer) KernelSyncHealthy() bool {
	return e.syncHealth.healthy()
}

// recordSync counts the outcome of one kernel sync and logs failures, at
// most once per syncFailureLogInterval.
func (e *Enforcer) recordSync(event *api.Event, err error) {
	switch {
	case err == nil:
		metrics.RecordPolicyMapSync(metrics.SyncSynced)
		metrics.RecordKernelSyncSuccess()
		e.recordKernelSyncOutcome(true)
	case errors.Is(err, errStaleDecision):
		metrics.RecordPolicyMapSync(metrics.SyncSkippedStale)
		e.recordKernelSyncFailure(err)
	case errors.Is(err, errNotKeyDetermined):
		metrics.RecordPolicyMapSync(metrics.SyncSkippedUnsound)
		e.recordKernelSyncFailure(err)
	case errors.Is(err, kernelmap.ErrNotKernelMatchable):
		metrics.RecordPolicyMapSync(metrics.SyncSkippedUnmatchable)
		e.recordKernelSyncFailure(err)
	default:
		metrics.RecordPolicyMapSync(metrics.SyncFailed)
		e.recordKernelSyncFailure(err)
		if ok, suppressed := e.syncFailLog.allow(time.Now()); ok && e.logger != nil {
			msg := fmt.Sprintf("sync %s decision to kernel policy map (userspace still enforces it)", event.GetType())
			if suppressed > 0 {
				msg += fmt.Sprintf("; %d similar failures suppressed", suppressed)
			}
			e.logger.LogError(err, msg)
		}
	}
}

func (e *Enforcer) syncDecision(event *api.Event, result *api.ActionResult, gen uint64, fieldsRead uint32) error {
	if e.policyGen.Load() != gen {
		return errStaleDecision
	}
	if event.Hook == "ptrace" && result.Action != api.ActionDeny {
		// PTRACE feedback is DENY-only: a miss already allows in the kernel,
		// so a userspace ALLOW must not install a reusable entry (that would
		// turn the target-scoped key into a first-touch allow fast path).
		// Generation-backed syncs bypass PolicyMapManager.SyncEvent, so the
		// gate belongs here where both write paths pass through.
		return nil
	}
	if !decisionDeterminedByKernelKey(e.policyMap, event, fieldsRead) {
		return errNotKeyDetermined
	}

	action := uint8(0)
	if result.Action == api.ActionDeny {
		action = 1
	}
	// Sync runs before ActionHandler.Enforce applies the audit downgrade, so
	// fold global audit mode in here: the kernel must never be stricter than
	// userspace, and an audit-flagged deny is only logged by the BPF side.
	audit := result.Audit || e.auditMode
	if result.Action == api.ActionDeny && audit {
		// The kernel computes blocked = is_enforce_enabled() && !val->audit,
		// so this deny will be logged, not refused. Count the gap between the
		// userspace decision and the kernel's actual behavior. Real kernel
		// denials (audit=false) are deliberately not counted here.
		metrics.RecordAuditSuppressedKernelDeny()
	}
	if e.generations != nil {
		return e.generations.kernel.SyncEvent(gen, event, action, audit)
	}

	if es, ok := e.policyMap.(eventPolicyMapSyncer); ok {
		return es.SyncEvent(event, action, audit)
	}

	var eventType uint8
	var pattern string

	switch event.GetType() {
	case api.EventTypeProcess:
		eventType = 0
		pattern = event.Filename
		if event.Process != nil {
			pattern = event.Process.Filename
		}
	case api.EventTypeFile:
		eventType = 1
		pattern = event.Filename
		if event.File != nil {
			pattern = event.File.Path
		}
	case api.EventTypeNetwork:
		eventType = 2
		if event.Network != nil {
			pattern = event.Network.RemoteAddr
		}
	}

	if pattern == "" {
		return fmt.Errorf("empty pattern: %w", kernelmap.ErrNotKernelMatchable)
	}

	if eventType == 2 {
		if ep, ok := e.policyMap.(endpointPolicyMapSyncer); ok {
			return ep.SetEndpointRule(event.CgroupID, eventType, pattern, event.Network.RemotePort, action, audit)
		}
	}

	return e.policyMap.SetRule(event.CgroupID, eventType, pattern, action, audit)
}

// syncFailureLogInterval rate-limits kernel sync failure logs: a full or
// broken map fails every sync, and the event loop must not drown in logs.
const syncFailureLogInterval = 10 * time.Second

// logLimiter allows one log per interval and counts what it suppressed.
type logLimiter struct {
	mu         sync.Mutex
	interval   time.Duration
	last       time.Time
	suppressed int
}

func (l *logLimiter) allow(now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	interval := l.interval
	if interval == 0 {
		interval = syncFailureLogInterval
	}
	if !l.last.IsZero() && now.Sub(l.last) < interval {
		l.suppressed++
		return false, 0
	}
	n := l.suppressed
	l.last, l.suppressed = now, 0
	return true, n
}
