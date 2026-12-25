package enforcer

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"runtime"
	"testing"

	"github.com/yasindce1998/warmor/internal/crypto/assignment"
	"github.com/yasindce1998/warmor/internal/policyhost"
	"github.com/yasindce1998/warmor/internal/telemetry"
)

func testEd25519Pub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestResolveActivationMode_Axes(t *testing.T) {
	pub := testEd25519Pub(t)

	_, mode, err := resolveActivationMode("policy.wasm", &Options{}, nil)
	if err != nil {
		t.Fatalf("default mode rejected: %v", err)
	}
	if mode != (activationMode{authority: authorityFile, backend: backendInProcess, mapMode: mapLegacy}) {
		t.Fatalf("unexpected default mode: %+v", mode)
	}

	_, mode, err = resolveActivationMode("policy.wasm", &Options{PolicyVerifyKey: pub}, nil)
	if err != nil {
		t.Fatalf("signed artifact mode rejected: %v", err)
	}
	if mode != (activationMode{authority: authoritySignedArtifact, backend: backendInProcess, mapMode: mapLegacy}) {
		t.Fatalf("unexpected signed artifact mode: %+v", mode)
	}

	collector := &telemetry.Collector{}
	effective, mode, err := resolveActivationMode("policy.wasm", &Options{
		PolicyVerifyKey:  pub,
		SignedAssignment: &assignment.Policy{},
		Telemetry:        collector,
		AuditMode:        true,
		LSMEnforce:       true,
		IntegrityMode:    "enforce",
	}, nil)
	if err != nil {
		t.Fatalf("signed assignment mode rejected: %v", err)
	}
	if mode != (activationMode{authority: authoritySignedAssignment, backend: backendInProcess, mapMode: mapLegacy}) {
		t.Fatalf("unexpected signed assignment mode: %+v", mode)
	}
	if effective.ExpectedAssignment == nil || effective.LSMEnforce || effective.IntegrityMode != "audit" {
		t.Fatalf("unexpected normalized options: %+v", effective)
	}
	if effective.Telemetry != nil {
		t.Fatal("expected telemetry collector to be detached in signed assignment mode")
	}

	_, mode, err = resolveActivationMode("policy.wasm", &Options{
		PolicyVerifyKey:   pub,
		SupervisedBackend: &policyhost.Config{},
	}, nil)
	if err != nil {
		t.Fatalf("supervised mode rejected: %v", err)
	}
	if mode != (activationMode{authority: authoritySignedArtifact, backend: backendSupervisedHost, mapMode: mapLegacy}) {
		t.Fatalf("unexpected supervised mode: %+v", mode)
	}

	_, mode, err = resolveActivationMode("policy.wasm", &Options{AuditMode: true}, &controllerActivation{})
	if err != nil {
		t.Fatalf("signed controller audit mode rejected: %v", err)
	}
	if mode != (activationMode{authority: authoritySignedController, backend: backendInProcess, mapMode: mapLegacy}) {
		t.Fatalf("unexpected controller mode: %+v", mode)
	}

	if runtime.GOOS == "linux" {
		_, mode, err = resolveActivationMode("policy.wasm", &Options{
			AtomicGenerations: true,
			RequireLSM:        true,
		}, nil)
		if err != nil {
			t.Fatalf("atomic generations mode rejected: %v", err)
		}
		if mode.mapMode != mapAtomicGenerations {
			t.Fatalf("unexpected map mode: %+v", mode)
		}
	}
}

func TestResolveActivationMode_Rejections(t *testing.T) {
	pub := testEd25519Pub(t)

	tests := []struct {
		name    string
		path    string
		opts    *Options
		signed  *controllerActivation
		wantErr error
	}{
		{
			name:    "controller requires audit",
			path:    "policy.wasm",
			opts:    &Options{},
			signed:  &controllerActivation{},
			wantErr: errSignedControllerAuditOnly,
		},
		{
			name:    "controller rejects verify key",
			path:    "policy.wasm",
			opts:    &Options{AuditMode: true, PolicyVerifyKey: pub},
			signed:  &controllerActivation{},
			wantErr: errSignedControllerAuditOnly,
		},
		{
			name:    "both assignment fields",
			path:    "policy.wasm",
			opts:    &Options{SignedAssignment: &assignment.Policy{}, ExpectedAssignment: &assignment.Policy{}},
			wantErr: errSignedAssignmentBothFields,
		},
		{
			name:    "signed daemon with supervised host",
			path:    "policy.wasm",
			opts:    &Options{PolicyVerifyKey: pub, SignedAssignment: &assignment.Policy{}, SupervisedBackend: &policyhost.Config{}},
			wantErr: errSignedDaemonSupervisedUnsupported,
		},
		{
			name:    "atomic generations with signed assignment",
			path:    "policy.wasm",
			opts:    &Options{PolicyVerifyKey: pub, ExpectedAssignment: &assignment.Policy{}, AtomicGenerations: true, RequireLSM: true},
			wantErr: errSignedAssignmentGenerationsStartup,
		},
		{
			name:    "atomic generations without require-lsm",
			path:    "policy.wasm",
			opts:    &Options{AtomicGenerations: true},
			wantErr: errAtomicGenerationsPlatform,
		},
		{
			name:    "atomic generations with YAML",
			path:    "policy.yaml",
			opts:    &Options{AtomicGenerations: true, RequireLSM: true},
			wantErr: errAtomicGenerationsYAML,
		},
		{
			name:    "supervised host with pool size",
			path:    "policy.wasm",
			opts:    &Options{PolicyVerifyKey: pub, SupervisedBackend: &policyhost.Config{}, WASMPoolSize: 2},
			wantErr: errWASMPoolSizeSupervised,
		},
		{
			name:    "supervised host without verify key",
			path:    "policy.wasm",
			opts:    &Options{SupervisedBackend: &policyhost.Config{}},
			wantErr: errSupervisedBackendRequiresSignedWASM,
		},
		{
			name:    "supervised host with YAML",
			path:    "policy.yaml",
			opts:    &Options{PolicyVerifyKey: pub, SupervisedBackend: &policyhost.Config{}},
			wantErr: errSupervisedBackendRequiresSignedWASM,
		},
		{
			name:    "signed assignment without verify key",
			path:    "policy.wasm",
			opts:    &Options{ExpectedAssignment: &assignment.Policy{}},
			wantErr: errSignedAssignmentRequiresVerifyKey,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "atomic generations with YAML" && runtime.GOOS != "linux" {
				t.Skip("linux-only check")
			}
			_, _, err := resolveActivationMode(tc.path, tc.opts, tc.signed)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("resolveActivationMode() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
