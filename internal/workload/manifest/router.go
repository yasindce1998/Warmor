package manifest

import (
	"errors"

	"github.com/yasindce1998/warmor/internal/workload"
)

// Route resolves one event's cgroup/lifetime identity against m using the
// fail-closed D2 rules in docs/design/selector-execution.md:
//
//   - Only a Verified Pod lookup evaluates namespace label selectors.
//   - A nil snapshot, LifetimeMismatch, IncompleteIdentity, or
//     ConflictingIdentity always routes to Unknown (never empty-label Pod
//     matching and never KnownHost), even if positiveHostEvidence is true.
//   - KnownHost is selected only when snapshot is non-nil, lookup returned
//     UnknownCgroup, and the caller supplied independent positiveHostEvidence
//     (a failed Pod lookup alone is never host evidence).
//
// Preparation only: this helper does not activate selectors, attach BPF maps,
// or change controller Pending status.
func Route(m *Manifest, snapshot *workload.Snapshot, cgroupID uint64, lifetime string, positiveHostEvidence bool) (Selection, workload.Reason, error) {
	if !m.valid() {
		return Selection{}, workload.UnknownCgroup, errors.New("manifest required")
	}
	if snapshot == nil {
		sel, err := m.SelectUnknown()
		return sel, workload.UnknownCgroup, err
	}
	id, reason := snapshot.Lookup(cgroupID, lifetime)
	switch reason {
	case workload.Verified:
		sel, err := m.SelectPod(id, reason)
		return sel, reason, err
	case workload.UnknownCgroup:
		if positiveHostEvidence {
			sel, err := m.SelectKnownHost()
			return sel, reason, err
		}
		sel, err := m.SelectUnknown()
		return sel, reason, err
	default:
		// LifetimeMismatch, IncompleteIdentity, ConflictingIdentity (and any
		// future non-verified reason) always fail closed to Unknown.
		sel, err := m.SelectUnknown()
		return sel, reason, err
	}
}
