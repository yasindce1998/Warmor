package enforcer

import (
	"context"
	"errors"
	"slices"

	"github.com/yasindce1998/warmor/internal/crypto/publication"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
	"github.com/yasindce1998/warmor/internal/policymeta"
)

const controllerPolicyName = "controller-publication.wasm"

type controllerActivation struct {
	verified publication.Verified
	manifest nodereceipt.Manifest
	commit   func() error
}

func prepareControllerActivation(v publication.Verified, commit func() error) (*controllerActivation, error) {
	if commit == nil {
		return nil, errors.New("signed controller activation requires a durable commit")
	}
	m := nodereceipt.ManifestForPublication(v)
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Posture != (nodereceipt.Posture{Audit: true}) {
		return nil, errors.New("signed controller activation requires node-wide audit posture")
	}
	return &controllerActivation{verified: v, manifest: m, commit: commit}, nil
}

// NewControllerPublication prepares exact verified bytes, checks runtime
// compatibility and commits them before returning an enforcer. The caller
// owns trust installation and must serialize it with startup and activation.
func NewControllerPublication(ctx context.Context, v publication.Verified, opts *Options, commit func() error) (*Enforcer, error) {
	signed, err := prepareControllerActivation(v, commit)
	if err != nil {
		return nil, err
	}
	return newEnforcer(ctx, controllerPolicyName, opts, signed)
}

// ActivateControllerPublication cannot be used to switch an existing unsigned
// or fleet evaluator into controller signing mode.
func (e *Enforcer) ActivateControllerPublication(v publication.Verified, commit func() error) error {
	if !e.controllerMode {
		return errors.New("enforcer is not in signed controller mode")
	}
	signed, err := prepareControllerActivation(v, commit)
	if err != nil {
		return err
	}
	return e.activatePolicy(controllerPolicyName, nil, signed.commit, nil, signed)
}

func checkControllerPublication(src policymeta.Source, m nodereceipt.Manifest) error {
	return src.Metadata().MatchArtifact(m.Digest, m.ABI, m.ArtifactCompiler, m.DefaultAction)
}

// setControllerActivation runs under activationMu or before the new enforcer
// is published. The manifest and pool identity are observed as one snapshot.
func (e *Enforcer) setControllerActivation(m nodereceipt.Manifest) {
	e.controllerPolicy = m
	e.activation.SignedPublicationID = m.SignedPublicationID
}

func (e *Enforcer) SignedControllerReceipt() (nodereceipt.Manifest, nodereceipt.Activation, error) {
	e.activationMu.Lock()
	defer e.activationMu.Unlock()
	if !e.controllerMode {
		return nodereceipt.Manifest{}, nodereceipt.Activation{}, errors.New("enforcer is not in signed controller mode")
	}
	a, err := e.activeReceiptLocked()
	if err != nil {
		return nodereceipt.Manifest{}, nodereceipt.Activation{}, err
	}
	m := e.controllerPolicy
	m.Sources = slices.Clone(m.Sources)
	return m, a, nil
}
