package telemetry

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestGenerationCollector_OverlappingIsolationAndBounds(t *testing.T) {
	var c GenerationCollector
	session := Session{Epoch: "epoch-1", SessionID: "sess-1"}
	if err := c.SetSession(session); err != nil {
		t.Fatal(err)
	}
	// Re-setting the same session preserves the sequence high-water.
	rev1 := Revision{PolicyID: "p1", PolicyVersion: 1, PolicyHash: strings.Repeat("a", 64)}
	rev2 := Revision{PolicyID: "p2", PolicyVersion: 2, PolicyHash: strings.Repeat("b", 64)}
	rev3 := Revision{PolicyID: "p3", PolicyVersion: 3, PolicyHash: strings.Repeat("c", 64)}

	s1, err := c.Prepare(Assignment{Session: session, AssignmentRevision: 10}, rev1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := c.Prepare(Assignment{Session: session, AssignmentRevision: 11}, rev2)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := c.Prepare(Assignment{Session: session, AssignmentRevision: 12}, rev3)
	if err != nil {
		t.Fatal(err)
	}

	// Activate gen 1 and gen 2 concurrently (active + retiring).
	if err := c.Activate(1, s1); err != nil {
		t.Fatal(err)
	}
	if err := c.Activate(2, s2); err != nil {
		t.Fatal(err)
	}
	if err := c.Activate(1, s1); !errors.Is(err, errGenerationSlotExists) {
		t.Fatalf("duplicate genID error = %v, want errGenerationSlotExists", err)
	}
	// Third concurrent generation must be refused until one retires.
	if err := c.Activate(3, s3); !errors.Is(err, errGenerationCollectorFull) {
		t.Fatalf("third gen error = %v, want errGenerationCollectorFull", err)
	}
	if c.ActiveCount() != MaxActiveGenerations {
		t.Fatalf("ActiveCount = %d, want %d", c.ActiveCount(), MaxActiveGenerations)
	}

	// Events for draining gen 1 and live gen 2 stay isolated.
	if !c.Record(1, true, false, false) || !c.Record(1, false, true, false) || !c.RecordLoss(1, 3) {
		t.Fatal("failed to record on active gen 1")
	}
	if !c.Record(2, false, false, false) || !c.Record(2, false, false, true) {
		t.Fatal("failed to record on active gen 2")
	}
	if c.Record(99, true, false, false) || c.RecordLoss(99, 1) {
		t.Fatal("unknown generation accepted events")
	}

	snap1 := c.Snapshot(1)
	snap2 := c.Snapshot(2)
	if snap1 == nil || snap2 == nil {
		t.Fatalf("missing snapshots: snap1=%v snap2=%v", snap1, snap2)
	}
	if err := snap1.Validate(); err != nil {
		t.Fatalf("snap1 invalid: %v", err)
	}
	if err := snap2.Validate(); err != nil {
		t.Fatalf("snap2 invalid: %v", err)
	}
	if snap1.Total != 1 || snap1.Denied != 1 || snap1.Errors != 1 || snap1.Lost != 3 {
		t.Fatalf("unexpected gen 1 counters: %+v", snap1)
	}
	if snap2.Total != 1 || snap2.Denied != 0 || snap2.Excluded != 1 || snap2.Lost != 0 {
		t.Fatalf("unexpected gen 2 counters: %+v", snap2)
	}
	if snap2.Sequence != snap1.Sequence+1 {
		t.Fatalf("sequence not monotonic across generations: snap1=%d snap2=%d", snap1.Sequence, snap2.Sequence)
	}

	// Same SetSession must not reset sequence high-water.
	if err := c.SetSession(session); err != nil {
		t.Fatal(err)
	}

	// Retiring gen 1 rejects further writes and frees a slot for gen 3.
	c.Retire(1)
	if c.Record(1, false, false, false) || c.Snapshot(1) != nil {
		t.Fatal("retired generation still accepted writes or returned snapshot")
	}
	if err := c.Activate(3, s3); err != nil {
		t.Fatalf("activate gen 3 after retiring gen 1 failed: %v", err)
	}
	snap3 := c.Snapshot(3)
	if snap3 == nil || snap3.Sequence != snap2.Sequence+1 {
		t.Fatalf("unexpected gen 3 sequence: %+v (prev %d)", snap3, snap2.Sequence)
	}

	// Overflow protection and sequence wrap guard.
	c.mu.Lock()
	c.slots[3].Lost = math.MaxUint64 - 1
	c.mu.Unlock()
	if !c.RecordLoss(3, 5) {
		t.Fatal("RecordLoss failed on gen 3")
	}
	if snap := c.Snapshot(3); snap == nil || !snap.Overflow {
		t.Fatalf("expected overflow flag on gen 3: %+v", snap)
	}

	// Seal drops all slots without resetting sequence.
	c.Seal()
	if c.ActiveCount() != 0 || c.Snapshot(2) != nil || c.Snapshot(3) != nil {
		t.Fatal("Seal did not clear all slots")
	}

	// Changing session clears state and rejects stale prepared snapshots.
	session2 := Session{Epoch: "epoch-2", SessionID: "sess-2"}
	if err := c.SetSession(session2); err != nil {
		t.Fatal(err)
	}
	if err := c.Activate(4, s3); !errors.Is(err, errGenerationSessionMismatch) {
		t.Fatalf("stale session snapshot accepted: %v", err)
	}
}
