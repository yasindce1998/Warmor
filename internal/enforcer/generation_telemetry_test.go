package enforcer

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/yasindce1998/warmor/internal/telemetry"
	"github.com/yasindce1998/warmor/pkg/api"
)

func TestGenerationTelemetry_ResolveModeRejections(t *testing.T) {
	pub := testEd25519Pub(t)

	_, _, err := resolveActivationMode("policy.wasm", &Options{
		Telemetry:           &telemetry.Collector{},
		GenerationTelemetry: &telemetry.GenerationCollector{},
	}, nil)
	if !errors.Is(err, errBothTelemetryCollectors) {
		t.Fatalf("both collectors error = %v, want %v", err, errBothTelemetryCollectors)
	}

	_, _, err = resolveActivationMode("policy.wasm", &Options{
		GenerationTelemetry: &telemetry.GenerationCollector{},
	}, nil)
	if !errors.Is(err, errGenerationTelemetryRequiresGenerations) {
		t.Fatalf("missing atomic generations error = %v, want %v", err, errGenerationTelemetryRequiresGenerations)
	}

	if runtime.GOOS == "linux" {
		_, _, err = resolveActivationMode("policy.wasm", &Options{
			AuditMode:           true,
			GenerationTelemetry: &telemetry.GenerationCollector{},
		}, &controllerActivation{})
		if !errors.Is(err, errSignedControllerAuditOnly) {
			t.Fatalf("controller mode error = %v, want %v", err, errSignedControllerAuditOnly)
		}

		// Legacy Telemetry stays rejected on atomic generations.
		_, _, err = resolveActivationMode("policy.wasm", &Options{
			AtomicGenerations:   true,
			RequireLSM:          true,
			PolicyVerifyKey:     pub,
			GenerationTelemetry: &telemetry.GenerationCollector{},
		}, nil)
		if err != nil {
			t.Fatalf("valid generation telemetry mode rejected: %v", err)
		}
	}
}

func TestGenerationTelemetry_OverlappingAttributionAndRetirement(t *testing.T) {
	e, k := generationEnforcer(t)
	e.auditMode = false
	e.actionHandler.auditMode = false
	e.actionHandler.terminate = func(*api.Event) (bool, error) { return true, nil }

	var collector telemetry.GenerationCollector
	session := telemetry.Session{Epoch: "epoch-g", SessionID: "sess-g"}
	if err := collector.SetSession(session); err != nil {
		t.Fatal(err)
	}
	e.generationTelemetry = &collector

	revAllow := telemetry.Revision{PolicyID: "allow", PolicyVersion: 1, PolicyHash: strings.Repeat("a", 64)}
	revDeny := telemetry.Revision{PolicyID: "deny", PolicyVersion: 2, PolicyHash: strings.Repeat("b", 64)}

	// Activate gen 2 (allow).
	if err := e.ActivateGenerationTelemetry(generationCandidate(t, 0), nil, telemetry.Assignment{Session: session, AssignmentRevision: 1}, revAllow); err != nil {
		t.Fatalf("activate gen 2: %v", err)
	}
	gen2ID := e.policyGen.Load()
	if collector.ActiveCount() != 1 {
		t.Fatalf("ActiveCount after gen 2 = %d, want 1", collector.ActiveCount())
	}

	// Capture an event on gen 2 before activating gen 3 (deny).
	oldEvent := &api.Event{PID: 0, UID: 1000, Filename: "/bin/old"}
	if !e.captureGeneration(oldEvent) || oldEvent.GenerationContext.ID != gen2ID {
		t.Fatalf("failed to capture gen %d event", gen2ID)
	}

	entered := make(chan struct{})
	k.drain = func(context.Context) error { close(entered); return nil }
	done := make(chan error, 1)
	go func() {
		done <- e.ActivateGenerationTelemetry(generationCandidate(t, 1), nil, telemetry.Assignment{Session: session, AssignmentRevision: 2}, revDeny)
	}()
	<-entered
	gen3ID := e.policyGen.Load()
	if gen3ID == gen2ID || collector.ActiveCount() != 2 {
		t.Fatalf("expected overlapping gen %d + gen %d (count=2), got count=%d", gen2ID, gen3ID, collector.ActiveCount())
	}

	// Process one event on live gen 3 (deny) and let the captured gen 2 event finish (allow).
	e.handleEvent(&api.Event{PID: 0, UID: 1000, Filename: "/bin/new"})
	e.handleEvent(oldEvent)
	if err := <-done; err != nil {
		t.Fatalf("activate gen 3: %v", err)
	}

	// Old slot must be retired after drain completes; new slot keeps strictly its own decision.
	if collector.ActiveCount() != 1 {
		t.Fatalf("ActiveCount after retirement = %d, want 1", collector.ActiveCount())
	}
	if collector.Snapshot(gen2ID) != nil {
		t.Fatalf("expected retired gen %d snapshot to be nil", gen2ID)
	}
	snap3 := collector.Snapshot(gen3ID)
	if snap3 == nil || snap3.Total != 1 || snap3.Denied != 1 {
		t.Fatalf("gen %d snapshot = %+v, want total=1 denied=1", gen3ID, snap3)
	}
	if snap3.Revision.PolicyID != "deny" {
		t.Fatalf("gen %d revision = %+v, want policy deny", gen3ID, snap3.Revision)
	}

	// If kernel.Activate fails for candidate gen 4, its telemetry slot must be retired.
	k.drain = nil
	k.activateErr = errors.New("injected activate failure")
	err := e.ActivateGenerationTelemetry(generationCandidate(t, 0), nil, telemetry.Assignment{Session: session, AssignmentRevision: 3}, revAllow)
	if err == nil {
		t.Fatal("expected kernel.Activate failure")
	}
	if collector.ActiveCount() != 1 {
		t.Fatalf("ActiveCount after failed activate = %d, want 1 (candidate slot leaked)", collector.ActiveCount())
	}
}
