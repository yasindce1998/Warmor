package enforcer

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"runtime"

	"github.com/yasindce1998/warmor/internal/wasm"
)

// policyAuthority identifies who authorizes policy bytes loaded by the enforcer.
type policyAuthority int

const (
	authorityFile policyAuthority = iota
	authoritySignedArtifact
	authoritySignedAssignment
	authoritySignedController
)

// executionBackend identifies where WASM policy decoding, compilation, and
// evaluation execute.
type executionBackend int

const (
	backendInProcess executionBackend = iota
	backendSupervisedHost
)

// mapActivation identifies how kernel policy maps transition between revisions.
type mapActivation int

const (
	mapLegacy mapActivation = iota
	mapAtomicGenerations
)

// activationMode captures the three orthogonal activation axes so startup
// validation and reload checks enforce one compatibility matrix.
type activationMode struct {
	authority policyAuthority
	backend   executionBackend
	mapMode   mapActivation
}

var (
	errSignedControllerAuditOnly              = errors.New("signed controller activation currently supports only node-wide in-process audit mode")
	errSignedAssignmentBothFields             = errors.New("specify only SignedAssignment or ExpectedAssignment, not both")
	errSignedDaemonSupervisedUnsupported      = errors.New("signed daemon mode with supervised backend is unsupported until its sole-store commit model is tested")
	errSignedAssignmentGenerationsStartup     = errors.New("signed assignments with atomic generations are unsupported until one separately reviewed commit/recovery model is validated")
	errSignedAssignmentGenerationsActivate    = errors.New("signed assignments with atomic generations are unsupported until one separately reviewed activation/commit-recovery integration is validated")
	errAtomicGenerationsPlatform              = errors.New("atomic generations require Linux --require-lsm without --no-lsm")
	errAtomicGenerationsYAML                  = errors.New("atomic generations require a compiled WASM startup policy")
	errWASMPoolSizeSupervised                 = errors.New("WASMPoolSize cannot be combined with supervised backend")
	errSupervisedBackendRequiresSignedWASM    = errors.New("supervised backend requires a verification key and compiled signed WASM")
	errSignedAssignmentRequiresVerifyKey      = errors.New("signed assignment mode requires an artifact verification key")
	errBothTelemetryCollectors                = errors.New("specify only Telemetry or GenerationTelemetry, not both")
	errGenerationTelemetryRequiresGenerations = errors.New("GenerationTelemetry requires atomic generations")
	errGenerationTelemetrySignedUnsupported   = errors.New("signed activation mode refuses generation telemetry")
)

// resolveActivationMode copies and normalizes opts, validates the combination
// of authority, execution backend, and kernel map activation, and returns the
// effective options alongside the resolved activationMode.
func resolveActivationMode(policyPath string, opts *Options, signed *controllerActivation) (Options, activationMode, error) {
	if opts == nil {
		opts = &Options{}
	}
	// Normalize once before loading any hooks. Audit/learning are global
	// dry runs, including independent integrity enforcement. Copy options
	// so the caller's requested posture remains unchanged.
	effective := *opts
	mode := activationMode{
		authority: authorityFile,
		backend:   backendInProcess,
		mapMode:   mapLegacy,
	}

	if effective.Telemetry != nil && effective.GenerationTelemetry != nil {
		effective.Telemetry.Seal()
		effective.GenerationTelemetry.Seal()
		return Options{}, activationMode{}, errBothTelemetryCollectors
	}

	if signed != nil {
		if !effective.AuditMode || effective.AtomicGenerations || effective.SupervisedBackend != nil ||
			effective.PolicyVerifyKey != nil || effective.SignedAssignment != nil || effective.ExpectedAssignment != nil ||
			effective.DefaultDeny || effective.Telemetry != nil || effective.GenerationTelemetry != nil || effective.LearningMode {
			return Options{}, activationMode{}, errSignedControllerAuditOnly
		}
		mode.authority = authoritySignedController
	}

	if effective.SignedAssignment != nil && effective.ExpectedAssignment != nil {
		return Options{}, activationMode{}, errSignedAssignmentBothFields
	}
	if effective.SignedAssignment != nil {
		if effective.SupervisedBackend != nil {
			return Options{}, activationMode{}, errSignedDaemonSupervisedUnsupported
		}
		effective.ExpectedAssignment = effective.SignedAssignment
	}

	if effective.ExpectedAssignment != nil {
		mode.authority = authoritySignedAssignment
	} else if signed == nil && len(effective.PolicyVerifyKey) == ed25519.PublicKeySize {
		mode.authority = authoritySignedArtifact
	}

	if effective.AuditMode || effective.LearningMode {
		effective.LSMEnforce = false
		if effective.IntegrityMode == "enforce" {
			effective.IntegrityMode = "audit"
		}
	}

	if effective.AtomicGenerations {
		mode.mapMode = mapAtomicGenerations
		if effective.Telemetry != nil {
			effective.Telemetry.Seal()
			return Options{}, activationMode{}, errGenerationTelemetryUnsupported
		}
		if mode.authority == authoritySignedAssignment {
			return Options{}, activationMode{}, errSignedAssignmentGenerationsStartup
		}
		if runtime.GOOS != "linux" || effective.SkipLSM || !effective.RequireLSM {
			return Options{}, activationMode{}, errAtomicGenerationsPlatform
		}
		if wasm.IsYAMLPolicy(policyPath) {
			return Options{}, activationMode{}, errAtomicGenerationsYAML
		}
	} else if effective.GenerationTelemetry != nil {
		effective.GenerationTelemetry.Seal()
		return Options{}, activationMode{}, errGenerationTelemetryRequiresGenerations
	}

	if effective.WASMPoolSize < 0 {
		return Options{}, activationMode{}, fmt.Errorf("invalid WASMPoolSize %d (must be >= 0)", effective.WASMPoolSize)
	}
	if effective.SupervisedBackend != nil {
		mode.backend = backendSupervisedHost
		if effective.WASMPoolSize > 0 {
			return Options{}, activationMode{}, errWASMPoolSizeSupervised
		}
		if len(effective.PolicyVerifyKey) != ed25519.PublicKeySize || wasm.IsYAMLPolicy(policyPath) {
			return Options{}, activationMode{}, errSupervisedBackendRequiresSignedWASM
		}
	}

	if mode.authority == authoritySignedAssignment {
		if effective.GenerationTelemetry != nil {
			effective.GenerationTelemetry.Seal()
			return Options{}, activationMode{}, errGenerationTelemetrySignedUnsupported
		}
		if len(effective.PolicyVerifyKey) != ed25519.PublicKeySize {
			return Options{}, activationMode{}, errSignedAssignmentRequiresVerifyKey
		}
		if effective.Telemetry != nil {
			// Schema-1 attribution requires a fully drained legacy activation.
			// Neither signed deployment nor overlapping captured generations may
			// reuse that single collector without its own reviewed identity model.
			effective.Telemetry.Seal()
			effective.Telemetry = nil
		}
	}

	return effective, mode, nil
}
