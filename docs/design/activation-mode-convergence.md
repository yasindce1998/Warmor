# Activation-mode convergence plan

**Status:** Design audit and convergence roadmap (based on `main` at `4b37d1d`, 2026-12-25).

Warmor currently has **five overlapping policy-activation and trust modes** plus **node receipts**, each guarded by ad-hoc cross-mode rejection checks in [`newEnforcer`](../../internal/enforcer/enforcer.go), [`activatePolicy`](../../internal/enforcer/reload.go), [`ActivateAssignment`](../../internal/enforcer/signed_assignment.go), [`prepareControllerActivation`](../../internal/enforcer/controller_publication.go), and [`cmd/warmor-daemon/main.go`](../../cmd/warmor-daemon/main.go). This document records the current compatibility matrix directly from code and proposes an incremental path to a single coherent activation pipeline.

## Current compatibility matrix

| Mode | Commit ordering | Kernel atomicity | Incompatibilities enforced on `main` | Primary source |
|---|---|---|---|---|
| **Legacy in-process** (default) | `prepareKernel` -> `durableCommit` -> userspace swap -> `cache.Clear()` | Non-atomic (allow-on-miss window; rollback failure degrades enforcement) | None by itself; acts as fallback host for other modes | [`internal/enforcer/reload.go`](../../internal/enforcer/reload.go) |
| **Atomic generations** (`--experimental-atomic-generations --require-lsm`) | Register generation -> **kernel pointer commit** -> `durableCommit` -> retire old after drain (`ErrActivationPending` retains both evaluators) | Single-pointer swap on Linux BPF-LSM | Linux only, requires `--require-lsm`, rejects `--no-lsm`, rejects YAML startup policy, rejects `SignedAssignment` / `ExpectedAssignment`, rejects `Telemetry`, rejects signed controller publication | [`internal/enforcer/generation.go`](../../internal/enforcer/generation.go) |
| **Supervised policy host** (`--experimental-supervised-policy-host`) | Stages verified bytes into pinned `warmor-policy-host` child before kernel commit | Follows host map mode (works with legacy or atomic generations in VM CI) | Linux only, requires `--verify-key` and compiled `.wasm`, rejects `--wasm-pool-size > 0`, rejects `SignedAssignment`, rejects signed controller publication | [`internal/enforcer/backend.go`](../../internal/enforcer/backend.go) |
| **Signed fleet assignments** (`--signed-assignments`) | `agentstore` sole-store authority; `checkAssignment` validates digest/ABI/compiler/posture before commit | Legacy non-atomic only | Requires `--verify-key`, disables generic `ReloadPolicy` / `ActivatePolicy`, rejects `AtomicGenerations`, rejects `SupervisedBackend`, rejects signed controller publication, seals legacy telemetry | [`internal/enforcer/signed_assignment.go`](../../internal/enforcer/signed_assignment.go) |
| **Signed controller publication** (`NewControllerPublication` / `--publication-*`) | `checkControllerPublication` + checkpointed commit; `controllerFault` latch on indeterminate/rollback failure | Legacy non-atomic only | Requires `AuditMode: true` (`Posture{Audit: true}`), disables generic reload and fleet activation, rejects `AtomicGenerations`, `SupervisedBackend`, `PolicyVerifyKey`, `SignedAssignment`, `ExpectedAssignment`, `DefaultDeny`, `Telemetry`, `LearningMode` | [`internal/enforcer/controller_publication.go`](../../internal/enforcer/controller_publication.go) |
| **Node receipts** (`--node-receipts`) | Reads committed `nodereceipt.Activation` snapshot under `activationMu` | Independent of map mode | Self-report only (not attestation); does not allocate a telemetry collector or lease | [`internal/enforcer/receipt.go`](../../internal/enforcer/receipt.go) |

## Why these modes clash

Three distinct axes are currently entangled instead of composed:

1. **Trust & authority source** (unsigned file, detached `--verify-key`, signed fleet assignment, signed controller publication).
2. **Execution backend** (in-process Wazero pool vs. supervised `warmor-policy-host` child).
3. **Kernel activation mechanism** (legacy in-place map rebuild vs. single-pointer generation swap).

Because the two activation mechanisms have **inverted commit orders** (legacy runs `durableCommit` before the userspace swap and after `prepareKernel`; atomic generations run the kernel pointer commit *before* `durableCommit` and expose `ErrActivationPending`), every authority source that owns a durable store (`agentstore` for signed assignments, checkpoint ledger for controller publications) must separately prove its recovery semantics against each mechanism.

## Recommended convergence sequence

Each phase should be a standalone, reviewable PR with explicit VM or fake-platform regression coverage:

### Phase 1: Unify activation errors and preflight checks behind a single descriptor *(implemented for `internal/enforcer`)*
- [`internal/enforcer/activation_mode.go`](../../internal/enforcer/activation_mode.go) introduces `policyAuthority`, `executionBackend`, `mapActivation`, `activationMode`, and `resolveActivationMode` so startup validation in `newEnforcer` enforces one compatibility matrix instead of inline checks, with shared error values reused by `reload.go` and `signed_assignment.go`.
- External CLI flags and existing rejection error strings remain unchanged. CLI-level preflight checks in `cmd/warmor-daemon` remain separate because they surface flag-specific remediation messages; `checkGenerationAssignmentMode` now delegates to `checkSignedBackendCombination` so signed+atomic rejection has one daemon-side definition.

### Phase 2: Define one durable-commit contract (`prepare -> live commit -> finalize/ack`) *(wired; durable-failure restart VM subtest added)*
- Standardize on the atomic-generation lifecycle (`prepare -> activate -> durableCommit -> drain -> acknowledgeDrain`, with `ErrActivationPending` reporting `ActivationUncertain() == true`).
- [`internal/enforcer/generation_recovery_test.go`](../../internal/enforcer/generation_recovery_test.go) verifies lifecycle ordering, path-change refusal while pending, tampered-bytes refusal before commit, and `durableCommit` idempotency (not re-invoked after drain failure once it succeeds).
- `generationActivation.hasDigest` ensures startup drain-only pending state (generation 1 draining ID 0) drains and proceeds to activate the next candidate instead of falsely failing a zero-digest check (`TestActivateGenerationCandidate_StartupPendingDrainsThenActivates`).
- `policyRevisionStager.updateHandler` removes the exact prior `previous` directory it replaced once commit/recovery succeeds (leaving unrelated interrupted `revision-*` directories untouched); [`prunePolicyRevisions`](../../cmd/warmor-daemon/policyrevision.go) provides an explicit, fail-closed sweep for orphaned directories.
- [`telemetry.GenerationCollector`](../../internal/telemetry/generation.go) is wired via `Options.GenerationTelemetry` and `Enforcer.ActivateGenerationTelemetry` (bounded `<= 2` overlapping slots, registered before `kernel.Activate`, retired on failure or post-drain). Legacy `telemetry.Collector` remains intentionally rejected on atomic generations via `errGenerationTelemetryUnsupported`.
- Crash/restart reconciliation subtest `durable-failure-restart-loads-last-durable` in [`tests/integration/generation_daemon_test.go`](../../tests/integration/generation_daemon_test.go) (required by `run-generation-daemon.sh` in `lsm-test.yml` on kernels `6.1.188` and `6.18.53`) verifies that when the kernel pointer flips to `B`, `durableCommit` fails, and the daemon stops before retry, a fresh restart loads the last durable revision `A` rather than unpublished live `B`.

### Phase 3: Enable atomic generations for signed modes (one at a time)
All refusal guards remain intact until the corresponding combined VM gate passes:

1. **Signed fleet assignments + atomic generations**
   - `signedPolicyManager.update` (`cmd/warmor-daemon/signedpolicy.go`) now retains the staged revision directory when `activate` returns `ErrActivationPending`, tracks it in `m.pending`, retries the original immutable revision before staging any new assignment, and no longer latches `m.fatal` when drain returns `ErrActivationPending` after a successful durable `agentstore` commit (non-pending errors after durable commit remain fatal; verified by `signedpolicy_pending_test.go`).
   - Combined preparation harnesses ([`internal/enforcer/generation_assignment_test.go`](../../internal/enforcer/generation_assignment_test.go) and [`cmd/warmor-daemon/signedpolicy_generation_test.go`](../../cmd/warmor-daemon/signedpolicy_generation_test.go)) exercise a real `agentstore.Store` against the atomic-generation lifecycle (`prepare -> activate -> store.Commit -> drain -> acknowledgeDrain`), covering pre-pointer-flip failures (`HighWater` untouched), post-pointer-flip store failures (`ErrActivationPending`, simulated restart loading last durable store, path-change and tamper refusals, retry resolving the same generation), and drain failures after durable `store.Commit` (no replay error; `signedPolicyManager.update` fails closed while clock health is expired and finishes drain cleanly after refresh without re-invoking `commit`).
   - Required VM acceptance: real BPF-LSM VM execution of the same crash/power-loss and replay-mark monotonicity scenarios before lifting `errSignedAssignmentGenerationsStartup`/`errSignedAssignmentGenerationsActivate` or `checkSignedBackendCombination`.
2. **Signed controller publication + atomic generations**
   - `controllerPublicationManager` (`cmd/warmor-daemon/controller_publication_linux.go`) captures `trust := m.trust` by value in `commit(v)`, tracks `ErrActivationPending` in `m.pending`, retries the original verified publication before reading newer projections, latches `m.blocked = true` while pending so receipts are suppressed, and lets `watch()` retry instead of exiting fatally (verified by `controller_publication_pending_test.go`).
   - `activateGenerationCandidate` (`internal/enforcer/generation.go`) now accepts in-memory `(data, sig)` candidates with pre-`Prepare` `check` and under-lock `onSwap` hooks, keeping the live map untouched and avoiding `controllerFault` on candidate rejection or pending commit (verified by `controller_generation_test.go`); `activatePolicy` also guards `signed != nil` inside `e.generations != nil` as defense in depth.
   - Combined preparation harness ([`internal/enforcer/controller_generation_store_test.go`](../../internal/enforcer/controller_generation_store_test.go)) exercises a real `publication.CheckpointStore` against `activateGenerationCandidate`, covering ABI-mismatch rejection before `Prepare`, post-flip store failure + reopened-store recovery of the last durable checkpoint, mismatched pending retry refusal, stale publication refusal, drain-retry commit idempotency, and receipt identity across restart while asserting `errSignedControllerAuditOnly` remains intact.
   - Required VM acceptance: real BPF-LSM VM execution of invalid candidate rejection, stale publication refusal, and fresh receipt quorum across atomic swap + restart (keeping `AuditMode` enforced until enforce-mode qualification finishes and `errSignedControllerAuditOnly` intact).
3. **Supervised policy host + signed assignments**
   - Code audit & preparation (`internal/enforcer/backend.go`, `internal/enforcer/generation.go`, `internal/enforcer/signed_assignment.go`, `internal/policymeta/observation.go`, `internal/policyhost/host.go`, `cmd/warmor-daemon/supervised.go`, `cmd/warmor-daemon/signedpolicy.go`):
     - `candidateBackend` already separates metadata observation (`policymeta.Source` via `hostEvaluator`) from in-process WASM loading, and `checkAssignment` already trusts child-observed metadata in host mode.
     - **Signature-path coupling (fixed):** `candidateBackend(path, data, sig)` now accepts caller-provided signature bytes and stages `(data, sig)` directly with zero filesystem reads when `data != nil`, failing closed if `sig` is empty. `generationPolicyBytes` returns both verified bytes and raw signature via `crypto.ReadVerifiedPolicyWithSignature` so atomic generations no longer re-read `.sig` from disk (closing a symlink-swap TOCTOU window).
     - **Dual declaration-digest pins (validation unified; wiring ready):** `policymeta.ValidateTrustedDigests` is now shared by `policyhost.New` and `signedPolicyManager.verification`. `checkSignedDeclarationPins` (`cmd/warmor-daemon/supervised.go`) enforces exact order-independent set equality between assignment and policy-host pins (verified by `TestCheckSignedDeclarationPins`), ready to be wired when `checkSignedBackendCombination` is lifted.
     - **Host retention bound (verified):** `DefaultSupervisedConfig` sets `MaxHosts: 2` (matching `active` + `retiring`). Both `activatePolicy` and `activateGeneration` close rejected candidates via `defer`, `activateGeneration` refuses new candidates while `g.pending != nil`, and `Host.Close()` waits synchronously on `<-h.done` before returning.
   - Required VM acceptance: run `supervised-host-outcomes.yml` with `--signed-assignments` (envelope signing, `agentstore` replay marks, clock lease, and child crash/restart) in both legacy and atomic map modes before lifting `errSignedDaemonSupervisedUnsupported`.

### Phase 4: Flip the Linux default
- Only after Phases 2–3 pass on supported kernels in CI (`lsm-test.yml`, `daemon-outcome-vm.yml`, `supervised-host-outcomes.yml`), make atomic generations the default on Linux hosts where BPF-LSM generation dispatch is available, keeping the legacy path only as an explicit fallback (or retiring it for non-atomic-capable kernels only).
- Consolidate the `enforcer.Options` documentation and remove experimental warnings only when the matrix shrinks to a single default path.

## Non-goals for this plan

- Does not change enforcement defaults (`--audit`, `--lsm-enforce`, `--require-lsm`, `--default-deny`).
- Does not enable Kubernetes pod-selector routing (tracked separately in [`docs/design/node-workload-coordinator.md`](node-workload-coordinator.md)).
- Does not turn node receipts into remote attestation.
