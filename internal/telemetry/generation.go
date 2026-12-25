package telemetry

import (
	"errors"
	"math"
	"sync"
)

// MaxActiveGenerations mirrors GenerationManager's structural bound: at most
// one active generation and one retiring/draining generation may hold live
// telemetry slots simultaneously.
const MaxActiveGenerations = 2

var (
	errGenerationCollectorFull   = errors.New("generation telemetry collector already holds maximum active generations")
	errGenerationSlotExists      = errors.New("generation telemetry slot already exists")
	errGenerationSessionMismatch = errors.New("collector session changed")
)

// GenerationCollector tracks per-generation acknowledged-decision counters
// while keeping one monotonic, session-wide sequence counter.
//
// Unlike the single-slot legacy Collector, overlapping active and retiring
// generations keep isolated counters so events draining from an older
// generation are never misattributed to a newer one. Wiring this collector into
// internal/enforcer's atomic-generation path remains a separate reviewed step;
// legacy Collector stays rejected on atomic generations.
type GenerationCollector struct {
	mu       sync.Mutex
	session  Session
	sequence uint64
	slots    map[uint64]*Snapshot
}

// SetSession binds the collector to s. Reusing the same session preserves the
// high-water sequence and live slots; switching sessions clears all slots and
// resets the sequence counter.
func (c *GenerationCollector) SetSession(s Session) error {
	if err := s.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == s {
		return nil
	}
	c.session, c.sequence, c.slots = s, 0, make(map[uint64]*Snapshot, MaxActiveGenerations)
	return nil
}

// Session returns the currently authorized session.
func (c *GenerationCollector) Session() Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// Prepare validates a and r and allocates a fresh ActivationID before the
// caller performs any live kernel commit.
func (c *GenerationCollector) Prepare(a Assignment, r Revision) (Snapshot, error) {
	id, err := NewID()
	if err != nil {
		return Snapshot{}, err
	}
	r.AssignmentRevision, r.ActivationID = a.AssignmentRevision, id
	s := Snapshot{SchemaVersion: SchemaVersion, Session: a.Session, Revision: r}
	if err := s.Session.Validate(); err != nil {
		return Snapshot{}, err
	}
	if err := r.Validate(); err != nil {
		return Snapshot{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != a.Session {
		return Snapshot{}, errGenerationSessionMismatch
	}
	return s, nil
}

// Activate registers a zero-counter telemetry slot for genID. It refuses
// duplicate IDs, mismatched sessions, invalid revisions, and more than
// MaxActiveGenerations concurrent slots.
func (c *GenerationCollector) Activate(genID uint64, s Snapshot) error {
	if err := s.Session.Validate(); err != nil {
		return err
	}
	if err := s.Revision.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.Session != c.session {
		return errGenerationSessionMismatch
	}
	if c.slots == nil {
		c.slots = make(map[uint64]*Snapshot, MaxActiveGenerations)
	}
	if _, exists := c.slots[genID]; exists {
		return errGenerationSlotExists
	}
	if len(c.slots) >= MaxActiveGenerations {
		return errGenerationCollectorFull
	}
	s.SchemaVersion = SchemaVersion
	s.Sequence, s.Total, s.Denied, s.Errors, s.Excluded, s.Lost, s.Overflow = 0, 0, 0, 0, 0, 0, false
	c.slots[genID] = &s
	return nil
}

// Record attributes one finalized userspace decision strictly to genID. It
// returns false if genID is retired, sealed, or unknown (never falling back to
// a different generation).
func (c *GenerationCollector) Record(genID uint64, denied, evaluationError, excluded bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.slots[genID]
	if s == nil {
		return false
	}
	inc := func(n *uint64) {
		if *n == math.MaxUint64 {
			s.Overflow = true
		} else {
			(*n)++
		}
	}
	switch {
	case evaluationError:
		inc(&s.Errors)
	case excluded:
		inc(&s.Excluded)
	default:
		inc(&s.Total)
		if denied {
			inc(&s.Denied)
		}
	}
	return true
}

// RecordLoss attributes known sensor loss strictly to genID.
func (c *GenerationCollector) RecordLoss(genID, n uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.slots[genID]
	if s == nil {
		return false
	}
	if math.MaxUint64-s.Lost < n {
		s.Overflow = true
	} else {
		s.Lost += n
	}
	return true
}

// Snapshot returns a copy of genID's counters stamped with the next monotonic
// session-wide sequence number. It returns nil if genID is unknown/retired or
// the session sequence is exhausted.
func (c *GenerationCollector) Snapshot(genID uint64) *Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.slots[genID]
	if s == nil || c.sequence == math.MaxUint64 {
		return nil
	}
	c.sequence++
	out := *s
	out.Sequence = c.sequence
	return &out
}

// Retire removes genID's slot once the generation has drained.
func (c *GenerationCollector) Retire(genID uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.slots, genID)
}

// Seal clears every live slot without resetting the session high-water sequence.
func (c *GenerationCollector) Seal() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.slots)
}

// ActiveCount returns the number of currently registered generation slots.
func (c *GenerationCollector) ActiveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.slots)
}
