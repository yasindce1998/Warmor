package coordinator

import (
	"errors"
	"sync"

	"github.com/opencontainers/go-digest"
	"github.com/yasindce1998/warmor/internal/workload"
	"github.com/yasindce1998/warmor/internal/workload/manifest"
)

// ErrCommitRevoked indicates that a delayed action could not commit because
// its event-time View, epoch, manifest digest, identity lifetime, or selection
// changed or was revoked before commit.
var ErrCommitRevoked = errors.New("workload action commit revoked")

// ActionLease binds one event-time RouteWithView outcome to its originating
// View, manifest, epoch, and exact cgroup/lifetime identity so delayed actions
// can be revalidated before commit.
//
// Preparation only: this type does not wire the daemon, controller, or kernel,
// and does not change WarmorPolicy spec.selector Pending status.
type ActionLease struct {
	view                 View
	manifest             *manifest.Manifest
	manifestDigest       digest.Digest
	selectionDigest      digest.Digest
	epoch                uint64
	cgroupID             uint64
	lifetime             string
	positiveHostEvidence bool
	reason               workload.Reason
	scope                manifest.Scope
}

// NewActionLease resolves an event's identity via RouteWithView and captures
// the resulting immutable lease alongside its RouteDecision.
func NewActionLease(m *manifest.Manifest, v View, cgroupID uint64, lifetime string, positiveHostEvidence bool) (ActionLease, RouteDecision, error) {
	d, err := RouteWithView(m, v, cgroupID, lifetime, positiveHostEvidence)
	if err != nil {
		return ActionLease{}, RouteDecision{}, err
	}
	return ActionLease{
		view:                 v,
		manifest:             m,
		manifestDigest:       m.Digest(),
		selectionDigest:      d.Selection.Digest(),
		epoch:                d.Epoch,
		cgroupID:             cgroupID,
		lifetime:             lifetime,
		positiveHostEvidence: positiveHostEvidence,
		reason:               d.Reason,
		scope:                d.Selection.Scope(),
	}, d, nil
}

// CommitFence serializes delayed workload action commits against identity or
// generation revocation so both orderings required by
// docs/design/node-workload-coordinator.md hold:
//
//   - Revocation before Commit: Commit fails with ErrCommitRevoked without
//     running action or writeback.
//   - Commit before Revocation: Revoke waits for any in-flight action/writeback
//     to finish, then executes retire before returning so no successor can
//     observe stale writeback.
//
// Preparation only: CommitFence models the userspace commit/revocation barrier
// and does not establish an atomic kernel transaction.
type CommitFence struct {
	mu             sync.Mutex
	epoch          uint64
	manifestDigest digest.Digest
	revoked        bool
	hasWriteback   bool
}

// NewCommitFence constructs a fence bound to one active identity epoch and
// manifest digest.
func NewCommitFence(epoch uint64, manifestDigest digest.Digest) *CommitFence {
	return &CommitFence{epoch: epoch, manifestDigest: manifestDigest}
}

// Commit revalidates lease against this fence and its live View before running
// action and optional writeback. If action returns an error, writeback is not
// invoked and no writeback state is recorded.
func (f *CommitFence) Commit(lease ActionLease, action func() error, writeback func()) error {
	if f == nil || action == nil {
		return errors.New("commit fence and action required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked || f.epoch == 0 || f.manifestDigest == "" {
		return ErrCommitRevoked
	}
	if lease.epoch == 0 || lease.epoch != f.epoch ||
		lease.manifest == nil || lease.manifestDigest == "" || lease.manifestDigest != f.manifestDigest ||
		lease.reason == Unavailable {
		return ErrCommitRevoked
	}
	cur, err := RouteWithView(lease.manifest, lease.view, lease.cgroupID, lease.lifetime, lease.positiveHostEvidence)
	if err != nil || cur.Reason == Unavailable || cur.Epoch != lease.epoch ||
		cur.Reason != lease.reason || cur.Selection.Scope() != lease.scope ||
		cur.Selection.Digest() != lease.selectionDigest {
		return ErrCommitRevoked
	}
	if err := action(); err != nil {
		return err
	}
	if writeback != nil {
		writeback()
		f.hasWriteback = true
	}
	return nil
}

// Revoke prevents any future commits on this fence. If a prior commit recorded
// writeback, Revoke runs retire once before returning (after waiting for any
// in-flight commit to finish).
func (f *CommitFence) Revoke(retire func()) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = true
	if f.hasWriteback && retire != nil {
		retire()
		f.hasWriteback = false
	}
}

// Revoked reports whether Revoke has been called on this fence.
func (f *CommitFence) Revoked() bool {
	if f == nil {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked
}

// HasWriteback reports whether a committed writeback has not yet been retired.
func (f *CommitFence) HasWriteback() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasWriteback
}
