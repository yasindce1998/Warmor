package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/yasindce1998/warmor/internal/agentstore"
	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
)

type pendingControllerPublication struct {
	verified publication.Verified
	commit   func() error
}

type controllerPublicationManager struct {
	mu         sync.Mutex // serializes trust installation, activation and receipt snapshots
	store      *publication.CheckpointStore
	target     publication.Target
	trustPath  string
	projection string
	trust      publication.TrustRevision
	pending    *pendingControllerPublication
	blocked    bool
}

func controllerPublicationTarget() publication.Target {
	return publication.Target{InstallationID: *controllerInstallID, Namespace: *controllerNamespace, Name: *controllerName, WatchNamespace: *controllerWatchScope}
}

func enrollControllerPublication() error {
	return agentstore.WithConfigurationLock(*controllerTrustPath+".lock", func() error {
		trust, err := publication.LoadTrustRevision(*controllerTrustPath, controllerPublicationTarget())
		if err != nil {
			return err
		}
		store, err := publication.EnrollCheckpointStore(*controllerStateDir, trust, *controllerEnroll)
		if err != nil {
			return err
		}
		return store.Close()
	})
}

func openControllerPublication() (*controllerPublicationManager, error) {
	target := controllerPublicationTarget()
	store, err := publication.OpenCheckpointStore(*controllerStateDir, target)
	if err != nil {
		return nil, err
	}
	return &controllerPublicationManager{store: store, target: target, trustPath: *controllerTrustPath, projection: *controllerProjection}, nil
}

func (m *controllerPublicationManager) close() { _ = m.store.Close() }

func (m *controllerPublicationManager) install() (publication.Checkpoint, error) {
	trust, err := publication.LoadTrustRevision(m.trustPath, m.target)
	if err != nil {
		return publication.Checkpoint{}, err
	}
	floor, err := m.store.InstallTrust(trust)
	if err != nil {
		return publication.Checkpoint{}, err
	}
	m.trust = trust
	return floor, nil
}

func (m *controllerPublicationManager) commit(v publication.Verified) func() error {
	trust := m.trust
	return func() error { return m.store.Commit(v, trust) }
}

func (m *controllerPublicationManager) initialize(ctx context.Context, opts *enforcer.Options) (*enforcer.Enforcer, error) {
	var enf *enforcer.Enforcer
	err := agentstore.WithConfigurationLock(m.trustPath+".lock", func() error {
		var err error
		enf, err = m.prepareStartup(ctx, opts)
		return err
	})
	return enf, err
}

func (m *controllerPublicationManager) prepareStartup(ctx context.Context, opts *enforcer.Options) (*enforcer.Enforcer, error) {
	floor, err := m.install()
	if err != nil {
		return nil, err
	}
	v, err := m.store.Recover(m.trust)
	if errors.Is(err, publication.ErrNoCommit) || errors.Is(err, publication.ErrSignature) {
		v, _, err = publication.ReadProjection(m.projection, m.trust.VerificationTrust(), floor)
	}
	if err != nil {
		return nil, err
	}
	return enforcer.NewControllerPublication(ctx, v, opts, m.commit(v))
}

func (m *controllerPublicationManager) start(enf *enforcer.Enforcer) error {
	return agentstore.WithConfigurationLock(m.trustPath+".lock", func() error {
		if err := m.checkInstalledTrust(); err != nil {
			return err
		}
		return enf.Start()
	})
}

func (m *controllerPublicationManager) checkInstalledTrust() error {
	trust, err := publication.LoadTrustRevision(m.trustPath, m.target)
	if err != nil {
		return err
	}
	if !m.trust.Equal(trust) {
		return publication.ErrTrust
	}
	return nil
}

func (m *controllerPublicationManager) reconcile(enf *enforcer.Enforcer) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entered := false
	err := agentstore.WithConfigurationLock(m.trustPath+".lock", func() error {
		entered = true
		return m.reconcileLocked(enf)
	})
	// A concurrent operator update has not been installed yet. Receipt reads
	// also take this lock and validate the trusted revision before reporting.
	return entered && m.blocked, err
}

func (m *controllerPublicationManager) reconcileLocked(enf *enforcer.Enforcer) error {
	return m.reconcileWith(enf.ActivateControllerPublication)
}

func (m *controllerPublicationManager) reconcileWith(activate func(publication.Verified, func() error) error) error {
	if m.pending != nil {
		err := activate(m.pending.verified, m.pending.commit)
		if err != nil {
			if errors.Is(err, enforcer.ErrActivationPending) || errors.Is(err, publication.ErrIndeterminate) {
				m.blocked = true
			}
			return err
		}
		m.pending = nil
		m.blocked = false
		return nil
	}
	previousTrust := m.trust
	floor, err := m.install()
	if err != nil {
		m.blocked = true
		return err
	}
	if !m.trust.Equal(previousTrust) {
		_, err = m.store.Recover(m.trust)
		m.blocked = err != nil
		if err != nil && !errors.Is(err, publication.ErrSignature) {
			return err
		}
	}
	v, _, err := publication.ReadProjection(m.projection, m.trust.VerificationTrust(), floor)
	if err == nil && v.Checkpoint() != floor {
		commit := m.commit(v)
		err = activate(v, commit)
		if err == nil {
			m.blocked = false
		} else if errors.Is(err, enforcer.ErrActivationPending) {
			m.pending = &pendingControllerPublication{verified: v, commit: commit}
			m.blocked = true
		}
	}
	if errors.Is(err, publication.ErrIndeterminate) {
		m.blocked = true
	}
	return err
}

func (m *controllerPublicationManager) receipt(enf *enforcer.Enforcer) func() (nodereceipt.Manifest, nodereceipt.Activation, error) {
	return func() (nodereceipt.Manifest, nodereceipt.Activation, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.blocked {
			return nodereceipt.Manifest{}, nodereceipt.Activation{}, publication.ErrTrust
		}
		var manifest nodereceipt.Manifest
		var active nodereceipt.Activation
		err := agentstore.WithConfigurationLock(m.trustPath+".lock", func() error {
			if err := m.checkInstalledTrust(); err != nil {
				return err
			}
			var err error
			manifest, active, err = enf.SignedControllerReceipt()
			return err
		})
		return manifest, active, err
	}
}

func (m *controllerPublicationManager) watch(ctx context.Context, enf *enforcer.Enforcer) (<-chan error, func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	fatal := make(chan error, 1)
	go func() {
		defer close(done)
		ticker := time.NewTicker(policyWatchInterval)
		defer ticker.Stop()
		var lastMessage string
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				blocked, err := m.reconcile(enf)
				if blocked && !errors.Is(err, enforcer.ErrActivationPending) {
					fatal <- fmt.Errorf("no authorized committed evaluator: %w", err)
					return
				}
				if err == nil {
					lastMessage = ""
				} else if err.Error() != lastMessage {
					lastMessage = err.Error()
					log.Printf("Signed controller publication ignored: %v", err)
				}
			}
		}
	}()
	return fatal, func() { cancel(); <-done }
}
