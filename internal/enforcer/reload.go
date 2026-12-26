package enforcer

import (
	"errors"
	"fmt"

	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/metrics"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/telemetry"
	"github.com/yasindce1998/warmor/internal/version"
	"github.com/yasindce1998/warmor/internal/wasm"
)

// ReloadPolicy reloads the policy without stopping the enforcer. With a
// verification key, a policy whose signature is missing or invalid is
// refused and the current policy stays active.
func (e *Enforcer) ReloadPolicy() error {
	return e.ActivatePolicy(e.policyPath, nil)
}

// ActivatePolicy serializes candidate activation with close/reload. In the
// experimental generation path the kernel+userspace live commit PRECEDES the
// error-returning durableCommit hook. An error after live commit wraps
// ErrActivationPending, retains both evaluators, and must not be acknowledged
// or compensated by changing a disk pointer alone. Retry the same immutable
// path; the ORIGINAL hook is retained and must be idempotent. Supply exactly
// one durable publication authority (agentstore in signed mode), not a chain
// of independent pointer/store transactions. Nil means no durable publication
// is requested, as for a standalone reload. No reader/worker-needed lock is held
// during the hook, but activationMu remains held: it must not reenter activation.
//
// The default legacy path instead drains events, prepares its single map, calls
// durableCommit and swaps userspace. It is NOT generation-atomic: default-deny
// misses may allow during rebuild and rollback errors mean degraded enforcement.
// See docs/design/generation-activation.md before implementing a backend adapter.
func (e *Enforcer) ActivatePolicy(path string, durableCommit func() error) error {
	if e.controllerMode {
		return errors.New("signed controller mode refuses generic reload/activation")
	}
	if e.signedAssignment {
		return errors.New("signed assignment mode refuses generic reload/activation")
	}
	return e.activatePolicy(path, nil, durableCommit, nil, nil)
}

func (e *Enforcer) activatePolicy(path string, expected *assignment.Policy, durableCommit func() error, snapshot *telemetry.Snapshot, signed *controllerActivation) error {
	e.activationMu.Lock()
	defer e.activationMu.Unlock()
	e.eventMu.RLock()
	closed := e.closed
	e.eventMu.RUnlock()
	if closed {
		return errors.New("enforcer closed")
	}
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if e.controllerFault.Load() {
		return publication.ErrIndeterminate
	}
	if e.generations != nil {
		if signed != nil {
			return errSignedControllerAuditOnly
		}
		if expected != nil || e.signedAssignment {
			return errSignedAssignmentGenerationsActivate
		}
		if snapshot != nil || e.telemetry != nil {
			if e.telemetry != nil {
				e.telemetry.Seal()
			}
			return errGenerationTelemetryUnsupported
		}
		return e.activateGeneration(path, durableCommit, nil)
	}
	e.logger.LogInfo(fmt.Sprintf("Reloading policy from: %s", path))

	pid := policyID(e.policyPath)
	var data []byte
	if signed != nil {
		data = signed.verified.Artifact()
	}
	newBackend, err := e.candidateBackend(path, data, nil)
	metrics.RecordPolicyLoad(pid, err)
	if err != nil {
		return err
	}

	newEvaluator := newBackend.evaluator
	activated := false
	defer func() {
		if !activated {
			newBackend.close()
		}
	}()
	if expected != nil {
		if err := e.checkAssignment(newEvaluator, *expected); err != nil {
			return err
		}
	}
	if signed != nil {
		if err := checkControllerPublication(newEvaluator, signed.manifest); err != nil {
			return err
		}
	}

	e.eventMu.Lock()
	defer e.eventMu.Unlock()
	e.decisionMu.Lock()
	err = e.prepareKernel(newEvaluator)
	if err == nil && durableCommit != nil {
		err = durableCommit()
	}
	if err != nil {
		// Dynamic cached kernel entries cannot be restored transactionally.
		restoreErr := e.prepareKernel(e.evaluator)
		e.decisionMu.Unlock()
		if signed != nil && (restoreErr != nil || errors.Is(err, publication.ErrIndeterminate)) {
			e.controllerFault.Store(true)
			e.activation = nodereceipt.Activation{}
		}
		if restoreErr != nil {
			e.activation = nodereceipt.Activation{} // kernel state is no longer acknowledged
			if signed != nil {
				return fmt.Errorf("%w: activation and kernel rollback failed: %w", publication.ErrIndeterminate, errors.Join(err, restoreErr))
			}
			return fmt.Errorf("activation failed: %w; kernel rollback failed (enforcement degraded): %v", err, restoreErr)
		}
		return fmt.Errorf("activation failed (previous userspace policy retained): %w", err)
	}

	// Atomic swap with mutex protection
	e.evaluatorMu.Lock()
	oldBackend := e.ownedBackend()
	e.evaluator = newEvaluator
	e.pool = newBackend.pool
	e.wasmRuntime = newBackend.runtime
	e.backend = newBackend
	e.policyID = pid
	e.policyGen.Add(1)
	// Receipt evidence is the committed pool's identity, never the optional
	// fleet telemetry snapshot/revision supplied by the caller. Publish both
	// under the same drain/activation locks before admitting new events.
	e.activation = e.captureActivation()
	if signed != nil {
		e.setControllerActivation(signed.manifest)
	}
	if e.telemetry != nil {
		if snapshot == nil {
			e.telemetry.Seal()
		} else {
			e.telemetry.Replace(*snapshot)
		}
	}
	e.evaluatorMu.Unlock()
	// The legacy path reuses one decision cache across evaluators. Drop every
	// verdict made by the old policy now, while eventMu still drains new
	// events and decisionMu still fences in-flight writers, so no decision
	// cached under the previous policy can outlive the userspace swap.
	e.cache.Clear()
	setCacheDependencies(e.cache, newEvaluator)
	e.decisionMu.Unlock()
	activated = true
	e.updateMapEntries()

	// Clean up old resources
	oldBackend.close()

	metrics.SetPolicyInfo(e.policyPath, version.Version)
	e.logger.LogInfo("✓ Policy reloaded successfully")
	return nil
}

// loadPolicyPath compiles a candidate into a fresh runtime and instance pool.
func (e *Enforcer) loadPolicyPath(path string) (*wasm.Runtime, *wasm.Pool, error) {
	// With a verify key, read the file once, verify it and load exactly
	// those bytes, before creating anything.
	var verifiedPolicy []byte
	if e.verifyKey != nil {
		data, err := ReadVerifiedPolicy(path, e.verifyKey)
		if err != nil {
			return nil, nil, fmt.Errorf("verify new policy: %w", err)
		}
		verifiedPolicy = data
	}

	// Create new runtime with compilation cache
	poolSize := effectiveWASMPoolSize(e.wasmPoolSize)
	newRuntime, err := wasm.NewRuntime(e.ctx, wasm.RuntimeConfig{
		CacheDir: wasm.DefaultCacheDir(),
		PoolSize: poolSize,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create new runtime: %w", err)
	}

	// Load new policy (supports both .wasm and .yaml/.yml)
	if verifiedPolicy != nil {
		if err := newRuntime.LoadPolicyBytes(e.ctx, verifiedPolicy); err != nil {
			newRuntime.Close(e.ctx)
			return nil, nil, fmt.Errorf("load new policy: %w", err)
		}
	} else if wasm.IsYAMLPolicy(path) {
		if err := newRuntime.LoadPolicyFromYAML(e.ctx, path); err != nil {
			newRuntime.Close(e.ctx)
			return nil, nil, fmt.Errorf("load new YAML policy: %w", err)
		}
	} else {
		if err := newRuntime.LoadPolicy(e.ctx, path); err != nil {
			newRuntime.Close(e.ctx)
			return nil, nil, fmt.Errorf("load new policy: %w", err)
		}
	}

	// Create new pool
	newPool, err := wasm.NewPool(e.ctx, newRuntime, poolSize)
	if err != nil {
		newRuntime.Close(e.ctx)
		return nil, nil, fmt.Errorf("create new policy pool: %w", err)
	}
	return newRuntime, newPool, nil
}
