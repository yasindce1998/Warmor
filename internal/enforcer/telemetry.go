package enforcer

import (
	"errors"
	"fmt"

	"github.com/yasindce1998/warmor/internal/metrics"
	"github.com/yasindce1998/warmor/internal/telemetry"
	"github.com/yasindce1998/warmor/pkg/api"
)

var errGenerationTelemetryUnsupported = errors.New("atomic generations with legacy telemetry require separately reviewed per-generation attribution")

// ActivatePolicyTelemetry preserves ActivatePolicy's durable commit semantics.
// All fallible telemetry preparation precedes the commit. Replacement happens
// while old events are drained and before new events can observe the evaluator.
// The caller passes the server-issued assignment and already verified artifact
// identity; this method does not relax artifact/signature verification.
func (e *Enforcer) ActivatePolicyTelemetry(path string, commit func() error, assignment telemetry.Assignment, revision telemetry.Revision) error {
	if e.generations != nil {
		if e.telemetry != nil {
			e.telemetry.Seal()
		}
		return errGenerationTelemetryUnsupported
	}
	if e.signedAssignment || e.controllerMode {
		return fmt.Errorf("signed activation mode refuses legacy telemetry activation")
	}
	if e.telemetry == nil {
		return fmt.Errorf("enforcer telemetry is not configured")
	}
	snapshot, err := e.telemetry.Prepare(assignment, revision)
	if err != nil {
		return err
	}
	return e.activatePolicy(path, nil, commit, &snapshot, nil)
}

// ActivateGenerationTelemetry activates a candidate under atomic generations
// while attaching a bounded per-generation telemetry slot to the new generation.
// The slot is registered before kernel.Activate can emit the new generation ID,
// retired on activation failure, and retired after drain completes for old IDs.
// Signed activation modes continue to refuse telemetry until attribution review.
func (e *Enforcer) ActivateGenerationTelemetry(path string, commit func() error, assignment telemetry.Assignment, revision telemetry.Revision) error {
	if e.controllerMode || e.signedAssignment {
		return errGenerationTelemetrySignedUnsupported
	}
	if e.generations == nil {
		return errGenerationTelemetryRequiresGenerations
	}
	if e.generationTelemetry == nil {
		return fmt.Errorf("enforcer generation telemetry is not configured")
	}
	snapshot, err := e.generationTelemetry.Prepare(assignment, revision)
	if err != nil {
		return err
	}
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
	return e.activateGeneration(path, commit, &snapshot)
}

// reportOutcome performs the same denial log, audit metric and telemetry
// reporting as the main WASM evaluation path for decisions made by a cache hit
// or an early deny (netfilter, sandbox, escape). It must be called after
// ActionHandler.Enforce, which may set result.Audit in global audit mode.
func (e *Enforcer) reportOutcome(event *api.Event, result *api.ActionResult, evaluationError error) {
	if result != nil {
		if result.Action == api.ActionDeny && !result.Audit && e.logger != nil {
			e.logger.LogDenial(event, result)
		}
		if result.Audit {
			metrics.RecordAuditDenied()
		}
	}
	e.recordEventTelemetry(event, result, evaluationError)
}

func (e *Enforcer) recordEventTelemetry(event *api.Event, result *api.ActionResult, evaluationError error) {
	if e.generations != nil && e.generationTelemetry != nil {
		if event == nil || event.GenerationContext == nil {
			return
		}
		excluded := result == nil || e.auditMode || e.learningMode
		denied := false
		if result != nil {
			excluded = excluded || result.Audit || (result.Action != api.ActionAllow && result.Action != api.ActionDeny)
			denied = result.Action == api.ActionDeny
		}
		e.generationTelemetry.Record(event.GenerationContext.ID, denied, evaluationError != nil, excluded)
		return
	}
	e.recordTelemetryDecision(result, evaluationError)
}

func (e *Enforcer) recordTelemetryDecision(result *api.ActionResult, evaluationError error) {
	if e.telemetry == nil || e.signedAssignment || e.generations != nil {
		return
	}
	excluded := result == nil || e.auditMode || e.learningMode
	denied := false
	if result != nil {
		excluded = excluded || result.Audit || (result.Action != api.ActionAllow && result.Action != api.ActionDeny)
		denied = result.Action == api.ActionDeny
	}
	e.telemetry.Record(denied, evaluationError != nil, excluded)
}
