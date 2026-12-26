package main

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/policyhost"
	"github.com/yasindce1998/warmor/internal/policymeta"
)

// Reject before trust/store bootstrap, outputs, monitors, or child startup. The
// signed daemon owns one agentstore publication; its combined backend commit
// model is not implied by the independent metadata/host APIs.
func checkSignedBackendCombination(signed, atomic, host bool) error {
	if signed && (atomic || host) {
		return errors.New("--signed-assignments cannot be combined with --experimental-atomic-generations or the supervised policy host: unsupported until one commit/recovery model is tested")
	}
	return nil
}

// checkSignedDeclarationPins verifies that assignment-config and policy-host
// declaration digest allowlists are both valid non-empty canonical sets and
// match exactly (ignoring order), preventing silent drift during rotation.
func checkSignedDeclarationPins(assignmentPins, hostPins []string) error {
	if err := policymeta.ValidateTrustedDigests(assignmentPins, false); err != nil {
		return err
	}
	if err := policymeta.ValidateTrustedDigests(hostPins, false); err != nil {
		return err
	}
	a := slices.Clone(assignmentPins)
	b := slices.Clone(hostPins)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		return errors.New("signed assignment and policy-host trusted declaration digests must match")
	}
	return nil
}

func supervisedBackendConfig(enabled bool, path, digest, declarations string, timeout, loadTimeout time.Duration) (*policyhost.Config, error) {
	if !enabled {
		if path != "" || digest != "" || declarations != "" || loadTimeout != 5*time.Second {
			return nil, errors.New("policy-host configuration requires --experimental-supervised-policy-host")
		}
		return nil, nil
	}
	if path == "" || digest == "" {
		return nil, errors.New("supervised backend requires --policy-host and --policy-host-sha256")
	}
	c := enforcer.DefaultSupervisedConfig(path, digest, timeout)
	if loadTimeout <= 0 || loadTimeout > c.InitializationTimeout {
		return nil, errors.New("--policy-host-load-timeout must be positive and at most 10s")
	}
	c.LoadTimeout = loadTimeout
	if declarations != "" {
		c.TrustedDeclarationDigests = strings.Split(declarations, ",")
	}
	return &c, nil
}
