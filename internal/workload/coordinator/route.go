package coordinator

import (
	"errors"

	"github.com/yasindce1998/warmor/internal/workload"
	"github.com/yasindce1998/warmor/internal/workload/manifest"
)

// RouteDecision captures one freshness- and epoch-fenced manifest routing
// outcome. When Reason is Unavailable, Epoch is 0 and Selection is always the
// Unknown scope (never VerifiedPod and never KnownHost).
type RouteDecision struct {
	Epoch     uint64
	Reason    workload.Reason
	Selection manifest.Selection
}

// RouteWithView resolves one event's cgroup/lifetime identity against a live
// coordinator View and manifest m, preserving both D2 rules and View freshness:
//
//   - An unready, expired, replaced, or stopped View always fails closed to
//     Unknown with Reason=Unavailable and Epoch=0, even if positiveHostEvidence
//     is true.
//   - Only a Verified identity from a still-current View evaluates namespace
//     label selectors. A View replacement or expiry observed mid-selection
//     degrades to Unknown with Reason=Unavailable.
//   - KnownHost requires a ready View, UnknownCgroup lookup, and independent
//     positiveHostEvidence.
//   - LifetimeMismatch, IncompleteIdentity, and ConflictingIdentity always fail
//     closed to Unknown.
//
// Preparation only: this helper does not enable selectors in the controller or
// establish atomic kernel enforcement transactions.
func RouteWithView(m *manifest.Manifest, v View, cgroupID uint64, lifetime string, positiveHostEvidence bool) (RouteDecision, error) {
	if m == nil {
		return RouteDecision{}, errors.New("manifest required")
	}
	unknown := func(reason workload.Reason, epoch uint64) (RouteDecision, error) {
		sel, err := m.SelectUnknown()
		if err != nil {
			return RouteDecision{}, err
		}
		return RouteDecision{Epoch: epoch, Reason: reason, Selection: sel}, nil
	}
	if !v.Ready() {
		return unknown(Unavailable, 0)
	}
	epoch := v.Epoch()
	id, reason := v.Lookup(cgroupID, lifetime)
	switch reason {
	case Unavailable:
		return unknown(Unavailable, 0)
	case workload.Verified:
		sel, err := m.SelectPod(id, reason)
		if err != nil {
			return RouteDecision{}, err
		}
		if !v.Ready() || v.Epoch() != epoch {
			return unknown(Unavailable, 0)
		}
		return RouteDecision{Epoch: epoch, Reason: reason, Selection: sel}, nil
	case workload.UnknownCgroup:
		if !v.Ready() || v.Epoch() != epoch {
			return unknown(Unavailable, 0)
		}
		if positiveHostEvidence {
			sel, err := m.SelectKnownHost()
			if err != nil {
				return RouteDecision{}, err
			}
			if !v.Ready() || v.Epoch() != epoch {
				return unknown(Unavailable, 0)
			}
			return RouteDecision{Epoch: epoch, Reason: reason, Selection: sel}, nil
		}
		return unknown(reason, epoch)
	default:
		return unknown(reason, epoch)
	}
}
