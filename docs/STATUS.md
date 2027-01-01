# Warmor Feature Status

**Source snapshot:** Detailed matrix last fully audited on `main` at [`99eb25a`](https://github.com/yasindce1998/Warmor/commit/99eb25a) (checked 2026-12-01), with targeted updates through [`f81ddbc`](https://github.com/yasindce1998/Warmor/commit/f81ddbc) (2027-01-01). Hosted results below are tied to the cited revisions. The [readiness checklist](PRODUCTION_READINESS_CHECKLIST.md) tracks open gates.

> **Later merges (delta since `99eb25a`):** Merged work includes the controller publication precondition fix ([#94](https://github.com/yasindce1998/Warmor/pull/94)), signed-publication design ([#96](https://github.com/yasindce1998/Warmor/pull/96)), opt-in signed controller publication envelope ([#97](https://github.com/yasindce1998/Warmor/pull/97)), Go `1.26.12` / `x/net` `v0.64.0` bump (`045afce`), workload-scoping qualification decisions ([#115](https://github.com/yasindce1998/Warmor/pull/115)), macOS ESF client rewrite ([#131](https://github.com/yasindce1998/Warmor/pull/131)), Kubernetes server mode / admission webhook / scan fixes ([#149](https://github.com/yasindce1998/Warmor/pull/149)), enforcer decomposition / `--wasm-pool-size` / top-level `require_complete_capture` / centralized activation-mode preflight ([#150](https://github.com/yasindce1998/Warmor/pull/150)), Phase 2 durable-commit contract tests / fail-closed D2 `manifest.Route` / `cilium/ebpf` `vmlinux.extra` note ([#151](https://github.com/yasindce1998/Warmor/pull/151)), `telemetry.GenerationCollector` and `prunePolicyRevisions` ([#152](https://github.com/yasindce1998/Warmor/pull/152)), reproducible `.agents/environment.json` ([#153](https://github.com/yasindce1998/Warmor/pull/153)), `GenerationCollector` + safe superseded-revision cleanup wiring ([#154](https://github.com/yasindce1998/Warmor/pull/154)), `signedPolicyManager` pending-dir retention + `coordinator.RouteWithView` ([#155](https://github.com/yasindce1998/Warmor/pull/155)), `pendingSignedRevision` tracking + `controllerPublicationManager.commit` trust snapshot ([#156](https://github.com/yasindce1998/Warmor/pull/156)), `controllerPublicationManager` pending retry + `watch()` continuation + supervised-mode audit ([#157](https://github.com/yasindce1998/Warmor/pull/157)), `ReadVerifiedPolicyWithSignature` + in-memory `(data, sig)` forwarding to `candidateBackend` ([#158](https://github.com/yasindce1998/Warmor/pull/158)), Phase 3 prep unifying `policymeta.ValidateTrustedDigests`, adding `checkSignedDeclarationPins`, extracting `activateGenerationCandidate`, and keeping drain-pending after durable `agentstore` commit retryable ([#159](https://github.com/yasindce1998/Warmor/pull/159)), bounded watcher hashing / daemon interval validation / selector key-presence / IPv6 in-cluster URL fixes ([#160](https://github.com/yasindce1998/Warmor/pull/160)), offline Phase 3 contract test filtering in `supervised-host-outcomes.yml` ([#162](https://github.com/yasindce1998/Warmor/pull/162)), controller reconcile timeout / watch backoff / relative kubeconfig paths / initial policy identity / unregistered-agent re-registration ([#163](https://github.com/yasindce1998/Warmor/pull/163)), compose hardening / mTLS insecure fallback block / rollout `PreviousActiveVersion` / dynamic receipt delay / `O_NONBLOCK` inside `os.Root` ([#164](https://github.com/yasindce1998/Warmor/pull/164)), operator-authoritative agent `labels` vs `reported_labels` via `PUT /api/v1/admin/agents/{id}/labels` ([#165](https://github.com/yasindce1998/Warmor/pull/165), `#120`), Kubernetes readiness Phases A–D: Helm metadata / optional `NetworkPolicy` selectors / controller alerts / CRD CEL / live webhook `kind-e2e` ([#166](https://github.com/yasindce1998/Warmor/pull/166)), opt-in `coordination.k8s.io/v1` `Lease` leader election + Helm HA ([#167](https://github.com/yasindce1998/Warmor/pull/167)), opt-in sanitized `core/v1` `Event` emission ([#168](https://github.com/yasindce1998/Warmor/pull/168)), non-interactive `warmorctl` subcommands (`version`, `probe`, `agents`, `policies`, `rollouts`) + opt-in `daemon.dropSysAdmin` ([#169](https://github.com/yasindce1998/Warmor/pull/169)), opt-in cluster-scoped `ClusterWarmorPolicy` (`cwp`, `--cluster-policies`, `controller.clusterPolicies.enabled: false`) ([#171](https://github.com/yasindce1998/Warmor/pull/171)), activation-mode convergence Phase 2 (`hasDigest` drain-only startup fallthrough, delegated `checkGenerationAssignmentMode`, `durable-failure-restart-loads-last-durable` VM subtest) ([#172](https://github.com/yasindce1998/Warmor/pull/172)), workload-scoped selector prerequisites (fail-closed `UnknownCgroup` check in `RouteWithView`, preparation-only `ActionLease` / `CommitFence` / `ErrCommitRevoked`; `spec.selector` stays `Pending`) ([#173](https://github.com/yasindce1998/Warmor/pull/173)), Phase 3.1 preparation harnesses (`generation_assignment_test.go`, `signedpolicy_generation_test.go`, `TestGenerationAssignment` in `supervised-host-outcomes.yml`) ([#174](https://github.com/yasindce1998/Warmor/pull/174)), Phase 3.2 preparation harness (`controller_generation_store_test.go`, `TestControllerGeneration` in `supervised-host-outcomes.yml`) ([#176](https://github.com/yasindce1998/Warmor/pull/176)), Phase 3.3 preparation harness (`supervised_signed_assignment_test.go`) + `linux-libc-dev` pin bump to `6.12.123-1` (`CVE-2026-146371`) ([#177](https://github.com/yasindce1998/Warmor/pull/177)), Kubernetes readiness Phase E opt-in `controller.podDisruptionBudget` (`enabled: false`, `minAvailable: 1`) + live `kind-e2e` validation for HA `controller.replicas=2`, `ClusterWarmorPolicy` webhook rejection/publish, `emitEvents`, PDB, and `Lease` holder failover ([#178](https://github.com/yasindce1998/Warmor/pull/178)), and live `server.enabled=true` mTLS single-writer `kind-e2e` smoke (RWO PVC, daemon registration metric, `:9091/metrics`) ([#179](https://github.com/yasindce1998/Warmor/pull/179)). All signed-mode refusal guards remain intact pending combined VM evidence. Advisory `LSM Integration (mainline-selftests)` (`#140`) awaits a tagged `cilium/ebpf` release containing upstream commit [`f09cbc1040`](https://github.com/cilium/ebpf/commit/f09cbc10405f1c3f86ed50e29830f0c6dbd9bf9e). See the [activation-mode convergence plan](design/activation-mode-convergence.md). Unchanged rows were last verified at `99eb25a`; verify any row against the code before relying on it.

This page distinguishes merged implementation from pending work and deployment
evidence. **Warmor is not production-ready; no release is cleared by this status
update.** “Shipped” below means reachable in this source snapshot, not proof of a
published artifact, deployed fleet, or completed production release gate. The
[readiness plan](PRODUCTION_READINESS_PLAN.md) preserves the original assessment
and acceptance gates; its dated findings must not be read as current status.

## Readiness snapshot — 2026-12-01

- On `99eb25a`, [daemon outcome CI](https://github.com/yasindce1998/Warmor/actions/runs/46586891535)
  passed on the stable channel and Linux 6.1.188; the [LSM workflow](https://github.com/yasindce1998/Warmor/actions/runs/46586891469)
  passed required generation, whole-daemon reload/recovery and broad-hook tests
  on 6.1.188 and 6.18.53. These cover actual kernel refusal, audit survival,
  verified nonroot termination, and specific reload and clean-restart scenarios
  in disposable VMs. [Supervised host outcomes](https://github.com/yasindce1998/Warmor/actions/runs/46586891603)
  also passed with both map modes on the stable kernel channel, using signed WASM
  artifacts. Signed **fleet assignments**, crash continuity and Kubernetes
  workload isolation are outside that evidence.
- The default reload path drains userspace event handling and guards stale
  cache/map writes, but its kernel map rebuild is **not generation-atomic**:
  default-deny misses may be allowed during rebuilding and rollback errors can
  leave degraded state. The merged opt-in `--experimental-atomic-generations
  --require-lsm` path prepares a complete unreachable map and publishes one
  generation pointer. It has targeted whole-daemon VM evidence, remains off by
  default and is not crash-continuous. See [generation activation](design/generation-activation.md).
- CRs report **Published, not Applied by default**; `Applied=Unknown`, `Ready=False`
  awaits acknowledgement. The merged explicit receipt mode
  (`warmor-controller --node-receipts` and the daemon's `--receipt-controller`,
  `--receipt-token-file`, `--receipt-ca`, `--receipt-manifest`) can report Applied
  only for a fresh exact-publication set from every required authorized daemon
  pod; consumers must honor `receiptExpiresAt`. These are authenticated node
  self-reports, **not attestation**, and prove neither kernel generation
  atomicity nor prevention. All non-nil selectors, including `{}`, stay
  **Pending**. Library identity/manifest work does not enable workload routing.
- **Resolved since `98d2b90`:** the earlier merged regression had
  [`manifest.SupportedCompilerVersion`](../internal/workload/manifest/manifest.go)
  pinned to `"6"` while [`compiler.Version`](../internal/compiler/schema.go) was
  `"7"`, rejecting manifest construction. #41 includes reviewed compatibility
  change `5a0bf5a` and real compiled-composition regressions; both versions are
  now **7**. This is **no longer a current-main blocker**. Manifest preparation
  still does not enable daemon/kernel workload routing.
- **Remote protection / release blockers:** read-only GitHub API checks on
  2026-12-01 returned `protected: false` for
  [`branches/main`](https://api.github.com/repos/yasindce1998/Warmor/branches/main)
  and `[]` for [repository rulesets](https://api.github.com/repos/yasindce1998/Warmor/rulesets).
  [PR #74](https://github.com/yasindce1998/Warmor/pull/74) merged the Debian
  overlay update after both controller scans passed in [PR Release validation](https://github.com/yasindce1998/Warmor/actions/runs/46582627010)
  at `eae8f41`. It also made both publishers depend on the exact-tag Linux VM
  gates. PR validation skips publication and the tag-specific calls.
  [v0.4.2](RELEASE_SUPPORT.md#release-history-note--v041-skipped-v042-current)
  remains the latest published release.

### Merged readiness milestones

The table summarizes merged work, with the remaining boundaries of each area.

| Merged PRs | Milestone | Remaining boundary |
|---|---|---|
| [#28](https://github.com/yasindce1998/Warmor/pull/28), [#29](https://github.com/yasindce1998/Warmor/pull/29), [#50](https://github.com/yasindce1998/Warmor/pull/50) | Strict policy semantics, bounded YAML expansion/document framing, ABI 5 argv/operation transport, audit safeguards, credential-bound agent APIs | Missing/truncated sensor input and real-node posture validation remain |
| [#30](https://github.com/yasindce1998/Warmor/pull/30), [#31](https://github.com/yasindce1998/Warmor/pull/31), [#32](https://github.com/yasindce1998/Warmor/pull/32) | Dashboard HTTP safety, verified pidfd targeting/outcomes, isolated bounded sink delivery | Termination is asynchronous; accepted SIGKILL is not syscall prevention; sinks are not lossless |
| [#33](https://github.com/yasindce1998/Warmor/pull/33), [#45](https://github.com/yasindce1998/Warmor/pull/45) | Guest initialization/allocator/preflight limits; separate supervised WASM-host API and command | Daemon still uses in-process evaluator; hard compilation isolation is not a completed release gate |
| [#34](https://github.com/yasindce1998/Warmor/pull/34), [#37](https://github.com/yasindce1998/Warmor/pull/37) | Bounded canary library, intelligence lifecycle and rolling drift | Automatic rollback unwired; daemon drift remains local-only |
| [#35](https://github.com/yasindce1998/Warmor/pull/35), [#44](https://github.com/yasindce1998/Warmor/pull/44), [#46](https://github.com/yasindce1998/Warmor/pull/46) | CRI identity preparation, node-local coordinator and bounded selection/composition libraries | Not wired into daemon/controller/kernel routing; compiler 6/7 compatibility regression resolved by #41 |
| [#36](https://github.com/yasindce1998/Warmor/pull/36), [#42](https://github.com/yasindce1998/Warmor/pull/42) | Dependency remediation; tested, digest-verified release artifact publication gates | Not a current vulnerability clearance or release approval; remote protection still absent |
| [#38](https://github.com/yasindce1998/Warmor/pull/38), [#49](https://github.com/yasindce1998/Warmor/pull/49) | Durable fleet state, drained activation and revision acknowledgement; explicit opt-in signed assignments with replay protection | Legacy kernel rebuild; local single-writer storage; signed mode is standalone, not combined with kernel generations or supervised Host |
| [#39](https://github.com/yasindce1998/Warmor/pull/39), [#40](https://github.com/yasindce1998/Warmor/pull/40) | Private recording/tool contracts; controller last-known-good publication and Kubernetes runtime safety | Incomplete capture is not replay equivalence; publication/local readiness is not per-node applied proof |
| [#41](https://github.com/yasindce1998/Warmor/pull/41) | Exact scoped kernel keys, truthful audit/refusal encoding, idle-reader shutdown, real-daemon VM outcome gate; compiler-7 manifest compatibility | Literal path identity is not inode/content/mount-namespace identity |
| [#43](https://github.com/yasindce1998/Warmor/pull/43) | Historical readiness progress checkpoint | Superseded for current merged/open status by this snapshot |
| [#47](https://github.com/yasindce1998/Warmor/pull/47) | Merged optional acknowledged userspace-decision telemetry and bounded server gate APIs | Library/embedded activation and submission wiring; no automatic rollout actuator, no telemetry-derived controller Applied proof, signed attribution remains disabled |
| [#48](https://github.com/yasindce1998/Warmor/pull/48), [#53](https://github.com/yasindce1998/Warmor/pull/53) | Shared policy-host declaration metadata and supervised enforcer Host integration | Experimental Linux opt-in, requires `--verify-key`; VM outcome evidence is scoped to tested configurations. Default compilation is still in-process |
| [#51](https://github.com/yasindce1998/Warmor/pull/51) | Opt-in kernel generation activation: `--experimental-atomic-generations --require-lsm`, one-pointer map publication, generation-tagged dispatch | Off by default; incompatible with signed assignments and acknowledged telemetry; crash continuity and workload routing remain open |
| [#52](https://github.com/yasindce1998/Warmor/pull/52), [#60](https://github.com/yasindce1998/Warmor/pull/60) | Compiler subprocess cleanup/output bounds and compiler artifact integration | Hard compilation isolation is still not a completed release gate |
| [#57](https://github.com/yasindce1998/Warmor/pull/57) | Authenticated node activation receipts (controller and daemon opt-in) | Node self-reports, not attestation; not an every-node enforcement or prevention proof. See [receipt boundaries](design/authenticated-node-receipts.md) |
| [#61](https://github.com/yasindce1998/Warmor/pull/61) | Windows ETW/eBPF stability hardening, bind/listen and identity capture | eBPF-for-Windows programs are still not built or run in CI; kernel blocking unverified |
| [#62](https://github.com/yasindce1998/Warmor/pull/62) | Shared agent control-plane contract and conformance suite | External control planes are separate integrations |
| [#66](https://github.com/yasindce1998/Warmor/pull/66)–[#69](https://github.com/yasindce1998/Warmor/pull/69) | Event-loss and capture-quality controls, tracepoint/LSM deduplication, additional dynamic kernel feedback, termination/sync telemetry and strict VM fixtures | Partial sensor coverage and best-effort delivery; no workload routing |
| [#72](https://github.com/yasindce1998/Warmor/pull/72) | Consistent Go and compiled glob semantics, cache input keys, pinned Rust toolchain identity and hermetic policy compilation | Hermetic inputs do not impose hard CPU/RSS isolation |

## Status legend

| Status | Meaning |
|--------|---------|
| **Shipped** | Reachable from a binary built from this merged source snapshot, with tests; not release/deployment certification |
| **Partial** | Reachable and works, with real gaps listed in "Known gaps" |
| **Library-only** | Go package exists and has unit tests, but no binary, flag or config value reaches it. It is not wired into the daemon or server. |
| **Experimental** | Code is reachable with a limited support or validation scope; CI evidence can cover explicitly tested configurations |
| **Missing** | Documented somewhere in the past but no code on `main` |

---

## 1. Linux enforcement core

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| Tracepoint monitoring (execve, openat, connect) | Partial | Tracepoint drop counters, capture-quality flags, and bounded LSM/tracepoint correlation for exec/connect/file. Exec captures up to 16 argv entries of 63 bytes each and the parent's comm and PID | Inputs can be incomplete and correlation does not pair every event. No end-to-end capture or delivery guarantee |
| LSM-BPF hooks (`bprm_check_security`, `file_open`, `socket_connect`, `socket_bind`, `socket_listen`, `ptrace_access_check`, `sb_mount`) | Partial | Seven hooks can attach when `CONFIG_BPF_LSM=y` and `bpf` is active. Eligible cached denies return `EPERM` with `--lsm-enforce`. Eligible exec/connect [default-deny allowlists](design/kernel-default-deny.md) also refuse misses | Other map misses normally allow and emit an event. The file hook observes; integrity has a separate IMA policy. No universal first-operation prevention |
| LSM event delivery (`--lsm-ringbuf-size`, `--on-event-loss`) | Partial | 4 MiB ring by default, batched reader wakeups, per-hook drops and userspace backpressure metrics. `--on-event-loss=deny` can refuse an unknown exec/connect/bind/listen/ptrace/mount on a full ring in enforce mode | Sustained overload can still drop observations. October figures below are historical |
| Kernel policy map population (WASM to BPF feedback) | Partial | Eligible exec/connect decisions plus bind, listen, ptrace and mount feedback. Entries depend on exact scoped keys and policy input declarations. Kernel sync failures and health are observable | File feedback, unrepresentable identities and unknown/temporal dependencies are excluded. Ptrace and mount feedback are deny-only. Literal path does not establish inode/content/mount-namespace identity. Default rebuild is non-atomic; deploy matching BPF objects and userspace |
| Userspace deny (all event types) | Partial | Non-audit DENY requests verified process termination. Linux uses pidfds, monotonic event/process lifetime checks and no numeric-PID fallback; attempted/succeeded/failed/refused outcomes are separate. Already kernel-denied LSM events skip duplicate termination | Detect-then-kill happens **after** the operation began/completed. Missing identity, stale events, namespace mismatch, unavailable pidfds or insufficient capabilities can refuse/fail termination; a deny decision is not proof of a kill. See [termination safety](PROCESS_TERMINATION_SAFETY.md) |
| `--audit` mode | Shipped | Overrides kernel and userspace enforcement, including integrity enforce mode and static-rule preloads; Windows uses ETW instead of blocking eBPF hooks. The Helm chart defaults to audit | Standalone CLI still defaults to userspace enforcement unless `--audit` is passed |
| Linux LSM posture flags | Shipped | `--lsm-enforce` requests blocking; `--require-lsm` requires LSM availability; `--require-enforce-posture` requires that requested blocking actually be established; `--no-lsm` skips LSM | `--require-lsm` alone does **not** enable blocking. Global audit overrides blocking. Signed required-default-deny additionally requires eligible domains |
| `sendto` / `recvfrom` hooks | Missing | None | No such hooks exist |
| Decision cache (userspace) | Partial | 10,000 entries, 5-minute TTL, O(1) LRU; input-aware keys include parent PID and host-computed capture quality. Trusted input declarations can elide PID/PPID; temporal rules and undeclared ABI ≥3 policies bypass caching | Guest dependency declarations remain a trust boundary; no workload-generation routing. October hit rates are historical |
| Hot reload (SIGHUP/file watcher) | Partial | Fresh candidate loads before draining old event handling/actions; failed load preserves the old evaluator. Successful activation resets cache/kernel state and retires old runtime after drain. YAML is compiled by content, not shadowed by sibling WASM | The default legacy rebuild has an allow-on-miss window and nontransactional rollback, with no generation tag on queued observations. The opt-in generation path retains both evaluators across a live commit and a pending durable hook; signed assignments and signed controller publications still refuse generic reload/SIGHUP/watchers and use their own activation owner |
| Fail-closed on WASM error | Shipped | An evaluation error, an exceeded `--eval-timeout` (default 50 ms) or the 16 MiB per-instance memory cap is treated as DENY | None known |
| `--log-level` | Shipped | Daemon forwards the setting; enforcer validates and honors it | None known |
| Process lineage | Partial | A tracker and enricher exist and run. The exec tracepoint reports the parent's PID, so Linux ancestry works and `parent_comm` reaches ABI v4 policies | Ancestry is unknown on Windows/macOS events (ETW reports PPID but not into the tracker; macOS reports neither). LSM-origin exec events carry no parent/argv. |
| Cgroup filter (`--cgroup-filter`, `auto`) | Partial | Exact cgroup filtering and periodic pod/descendant reconciliation; discovery/reader failures withdraw local readiness | Auto includes Warmor/system pods, has discovery lag and is not a selector or workload-identity guarantee. Real-node cgroup/CNI/capability validation remains |

## 2. Policy engine and toolchain

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| YAML DSL + `warmor-compile` | Shipped | Strict unknown-key, variable, rule-name, operator/type and numeric-range validation. YAML argv reads captured space-joined argv, not the executable path; network operation reads the actual event operation. Invalid WASM actions fail closed and are not cached/synced | Needs `cargo` and the wasm32 target. Newly compiled argv/network-operation rules require ABI 5 agents. Missing/truncated sensor inputs remain a coverage limitation; see the authoring guide |
| Capture-quality policy controls (ABI 6) | Partial | Top-level `require_complete_capture: true` (or legacy `variables.require_complete_capture: true`) declarations enable a host-side check; `--on-incomplete-input` chooses `log` (default), `audit` or `deny` | The check applies to declared fields with capture-quality information. It cannot recover observations dropped upstream |
| YAML policy passed directly to `warmor-daemon --policy x.yaml` | Partial | The daemon compiles the YAML at load time | Needs `cargo` and the wasm32 target **on the enforcing host**. The distroless container image has neither. Pass a precompiled `.wasm` instead. |
| `examples/policies/*.yaml` | Shipped | 7 example policies, all validate | CI validates every YAML policy with `warmor-compile --validate` and fails on an invalid one. |
| `policies/yaml-example/**` | Shipped | 53 categorized YAML policies, all pass `warmor-compile --validate` | Not tested against live events in CI |
| Rust policy crates (`policies/*`) | Shipped | All 10 crates build for `wasm32-unknown-unknown`, use the JSON ABI (`evaluate_syscall`), and have real-host contract tests (`TestPolicyCrates`), including ABI 4 process context and ABI 3 time context. Wrong export signatures are rejected | `bytes_sent`/`bytes_recv` are unavailable (no sendto/recvfrom hooks). Undeclared ABI ≥3 modules conservatively bypass caching/kernel feedback. Local tests may skip absent crate artifacts; the release gate requires them |
| `warmor-learn` | Partial | Reads ndjson/stdin, including `--follow`, and emits compiler-valid path/endpoint allowlist proposals; rejects unsupported hooks and incomplete target evidence | Offline proposal only, not semantic equivalence or a safe-to-deploy allowlist. See [tool contracts](POLICY_TOOL_CONTRACTS.md) |
| `warmor-simulate` | Partial | Replays `events-*.ndjson` against YAML/WASM; schema v2 private recordings preserve policy input and historical outcomes; legacy/redacted evidence and evaluation errors are reported separately | Replay never signals processes or proves live enforcement/capture completeness. Daemon has no event-store sink; use `--event-sink file:` with the expected filename. `--since` accepts durations and days |
| `warmor-policy-gen` | Shipped | Generates a policy from ndjson audit logs | None known |
| `warmor-sbom-policy` | Shipped | Generates a policy from SPDX/CycloneDX SBOMs | None known |
| `warmor-policy-diff`, `warmor-policy-merge` | Partial | Compiler-validated inputs/output; diff reports defaults, variables, order and rule changes | Structural diff is not equivalence; fingerprint-based `union`/`intersection`/`deny-wins` are editing strategies, not Boolean decision composition |
| `warmor-policy-bundle` | Shipped | OCI push/pull of policy bundles, Ed25519 `--keygen`, `--sign-key`, `--verify-key` | Signature verification only happens in `--pull --verify-key` |
| Policy signature verification in the daemon | Shipped | `--verify-key` checks detached Ed25519 signatures over exact WASM bytes at startup/reload/download; invalid signatures retain the old policy | This mode alone has no assignment authorization or replay protection; YAML is refused. Separate signed-assignment opt-in is described below |
| Signed deployment assignments (`--signed-assignments`, PR #49) | Partial, opt-in | Separate artifact/assignment trust, exact audience/scope, fresh trust/time checks, immutable revisions and durable replay marks. Signed root `assignment.json` in `agentstore` is the **sole publication/startup authority**, replacing legacy `current`/`previous` commits. Phase 3.1/3.2/3.3 offline preparation harnesses exercise `agentstore`, `publication.CheckpointStore`, and standalone `warmor-policy-host` ([#174](https://github.com/yasindce1998/Warmor/pull/174), [#176](https://github.com/yasindce1998/Warmor/pull/176), [#177](https://github.com/yasindce1998/Warmor/pull/177)) | Merged standalone daemon/relay path only, **not** generation-atomic or supervised Host integration and not evidence of a deployed production fleet. Production refusal guards remain intact pending combined VM acceptance. Requires independently provisioned declaration-digest pins and clock-health input; generic reload is refused. See [operator contract](SIGNED_POLICY_ASSIGNMENTS.md) |
| Supervised whole-WASM policy host | Experimental opt-in, off by default | Routes decoding, compilation and evaluation to a pinned `warmor-policy-host` child. Hosted whole-daemon outcomes passed with signed artifacts in legacy and atomic map modes; Phase 3.3 adds an offline `warmor-policy-host` + `agentstore` harness ([#177](https://github.com/yasindce1998/Warmor/pull/177)) | Requires `--verify-key` and an administrator-pinned host binary. The default backend remains in-process. Host isolation and signed fleet assignment integration remain open; refusal guards remain intact pending combined VM acceptance. See [activation contract](design/supervised-host-activation.md) |
| Temporal constraints in YAML (`temporal:`) | Shipped | `max_container_age`, `min_container_age`, `time_of_day` (UTC, midnight wrap), `days_of_week`, compiled into the WASM policy; the rule acts outside the window. See [Temporal Policies](temporal-policies.md) | Container age is Linux-only and needs a container cgroup and `hostPID`; unknown age fails closed, so age rules also act on host processes. Event types with temporal rules bypass the decision cache and the kernel fast path. Not allowed on `allow` rules. |

### Current defaults and resource boundaries (source, not measurements)

- [`internal/enforcer/enforcer.go`](../internal/enforcer/enforcer.go) defaults to
  `runtime.NumCPU()` in-process WASM instances at startup **and reload** when
  `--wasm-pool-size` is `0` (default), while event handling remains serial.
  Operators can pass `--wasm-pool-size 1` to avoid per-CPU instance memory
  overhead; cgroup-memory-aware auto-sizing is not shipped. The default is not
  a single instance or `GOMAXPROCS`.
- [`internal/wasm/runtime.go`](../internal/wasm/runtime.go) limits each instance
  to 256 × 64 KiB pages (**16 MiB**), not total daemon RSS. Guest initialization
  defaults to **5 s per initialization entry point** (load/probe, pool build or
  replacement), not one total daemon-startup deadline; evaluations default to
  **50 ms** (`--eval-timeout`). Module input
  is capped at **64 MiB**. Preflight/context checks do **not** impose hard
  host-side compilation CPU/RSS/wall-time isolation on the default backend.
- [Helm defaults](../deploy/helm/warmor/values.yaml): daemon requests
  **100m CPU / 128Mi**, limits **500m / 256Mi**; controller requests
  **100m / 256Mi**, limits **500m / 1Gi**, cache volume limit **1Gi**. These
  are configured budgets, not evidence that the CPU-sized instance pool fits or
  meets performance targets. Fleet-store and controller publication budgets are
  separate from the WASM runtime cap; see their linked operator contracts.

## 3. Event streaming and observability

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| Event sinks `stdout`, `file:<path>` (with rotation), `webhook:<url>` | Partial | Independent bounded delivery queues; network deadlines/retry budgets; private file recordings; stdout/webhook omit full policy input by default | Queue/retry/shutdown losses are counted best effort, not durable audit delivery. Slow filesystem/stdout and cooperative custom sinks remain limits. See [reliability](streaming-reliability.md) and [privacy](POLICY_TOOL_CONTRACTS.md) |
| SIEM / CEF syslog sink | Partial | `--event-sink syslog:[udp\|tcp://]host:port` (bare address = UDP), CEF formatting and optional MITRE labels | Bounded best-effort delivery, no durable spool or delivery guarantee |
| Prometheus `/metrics` and `/health` on `--metrics-port` | Shipped | `warmor_events_total`, `warmor_cache_*`, `warmor_evaluation_latency_microseconds`, `warmor_policy_info`, `warmor_events_processing_errors_total`, `warmor_audit_denied_total`, plus the LSM-decision, policy-load, heartbeat, agent, WASM-exec and loader-status metrics, and the intelligence gauges (`warmor_attack_graph_*`, `warmor_blast_radius_*`, with `--attack-graph`). The policy server serves its own `warmor_drift_*` gauges on `--metrics-port`. | None known |
| Daemon/controller `/ready` | Partial | Daemon readiness checks the active event loop, capture and configured scope health, and fails after a signed controller activation fault ([`readiness.go`](../internal/enforcer/readiness.go)); controller readiness requires recent successful local reconciliation | Local health is **not** exact-digest node acknowledgement, workload admission control, or proof of prevention. Metrics endpoints need network protection |
| Grafana dashboards / docker-compose monitoring stack | Shipped | Dashboards and alert rules are provisioned and reference updated metrics | None known |
| SSE web dashboard (`/dashboard`) | Shipped | `--dashboard-port <port>` serves `/dashboard` (live policy evaluations over SSE, embedded UI) on its own HTTP server (no write timeout, so streams survive) | Shows policy evaluations only; attack graph and blast radius are exposed as metrics, not in the dashboard UI. Defaults to loopback; optional token-backed Basic auth and explicit `--dashboard-bind` for remote access. Use a TLS/authenticating reverse proxy; see [dashboard access](dashboard.md) |
| Windows Event Viewer | Partial | Service lifecycle messages (`warmor-daemon service install`) | Policy events are not written to Event Viewer |

## 4. Fleet management

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| `warmor-server` REST API and durable state | Partial | Agent/admin APIs, manual rollouts and durable revisions/assignments/registrations; production CLI requires authenticated TLS and `--state-file` unless explicit `--insecure`. Runtime binding ownership follows authenticated identity. The Helm chart can deploy it single-writer (`server.enabled`) with Recreate strategy, ReadWriteOnce state, mTLS/JWT Secrets, local `/health`/`/ready` on 9090 and optional metrics on 9091 | Local single-writer snapshot, not HA; full snapshot rewritten on each heartbeat. Embedded defaults can remain ephemeral; drift/canary counters are not durable. Helm `/ready` is local process readiness, not fleet health or applied-policy proof. See [state/recovery](POLICY_SERVER_STATE.md) |
| Public agent control-plane contract (`pkg/controlplane`) | Shipped | Protocol v1 wire types, routes, headers, query parameters and size limits published for hosted control planes; the server and agent use the same constants, a conformance suite and external-consumer module run in CI, and the compatibility policy is in [control-plane-protocol.md](control-plane-protocol.md) | Advisory version headers only — unknown versions are ignored, not rejected. No hosted control plane ships from this repo; the `warmor-saas` boundary and repo layout are proposed in [ADR 0001](design/adr-0001-warmor-saas-boundary.md) and [the layout](design/warmor-saas-repo-layout.md) |
| mTLS, JWT (HMAC and EdDSA libraries; server uses HMAC) | Shipped | Agent requests require ID matching JWT subject or certificate CommonName; downloads are assignment-limited; cross-runtime binding mutation is refused; admins retain cross-agent access | Migrate generic/shared credentials. Registration labels are still agent-reported, not attested runtime scope |
| Daemon policy download and activation | Partial | Full `(policy ID, version, digest)` comparison; failed activation is retried without advancing active identity. POSIX immutable module/signature revisions preserve a bootable last-known-good pair. Acknowledgement follows drained activation and durable publication | Heartbeat identity is authenticated **self-report**, not an attested node application receipt. Windows `--server` is explicitly refused. The default activation is not generation-atomic and is incompatible with the opt-in generation path; revision GC is not implemented. Fallback seed remains incompatible with `--verify-key` |
| Percentage rollouts (A/B, consistent hashing) | Shipped | Create, ramp, complete and abort through the admin API (`warmorctl`'s Rollouts tab is view-only) | Ramping is manual |
| Acknowledged decision telemetry / canary analysis | Partial: opt-in APIs and embedded collector | Bounded per-activation userspace allow/deny/error populations, authenticated session/assignment fences and server-side gate APIs; cache hits count as events | Not successful enforcement, kernel traffic or full capture quality; daemon receipt mode does not allocate a collector or lease. No automatic rollout actuator; signed deployment telemetry is sealed pending a signed attribution contract. See [telemetry contract](design/canary-acknowledged-telemetry.md) |
| Canary auto-rollback (deny-rate analyzer) | Library-only actuator | `CanaryAnalyzer` and optional acknowledged telemetry gate APIs exist with tests | No end-to-end automatic rollout/rollback owner. **There is no automatic rollback.** |
| Drift observations / z-score comparison | Partial: local collection ships | `--drift` collects bounded host event-type+comm rates over a rolling ten-minute window. Periodic maintenance expires idle state independently of attack graphs and heartbeats. The daemon omits fingerprints without real workload identity; `--drift-image-key` is deprecated and ignored. Server comparator, authenticated `/api/v1/admin/drift`, and unlabelled `warmor_drift_*` totals remain available for identified integrations. See [design and migration](design/fleet-drift.md) | Daemon fleet submission is withheld pending runtime-backed identity and per-workload collection; no policy-hash fallback. Server fingerprints are in memory and lost on restart |
| `warmorctl` TUI | Shipped | Tabs for dashboard, agents, policies, rollouts and certs. The Certs tab generates a CA, certs and a signing key (keys `g` and `s`). | There is no non-interactive `warmorctl certs generate` or `warmorctl agents list` subcommand |
| `warmor-server policy sign` | Missing | None | Use `warmor-policy-bundle --sign-key` |
| `warmor-daemon --verify-policy-sig --signing-pub` | Missing | Use `--verify-key` | Never existed under these names |

## 5. Container runtime and Kubernetes

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| Helm chart `deploy/helm/warmor` | Partial; audit-first smoke path | Baked WASM, runtime init validation, policy watcher, chart schema/posture checks, probes, image digest overrides, `NetworkPolicy` (with optional `metricsFrom`/`webhookFrom`/`apiServerCIDRs`/`daemonEgressCIDRs`), Artifact Hub metadata (`appVersion: "0.4.2"`), controller `PrometheusRule` alerts, CRD CEL validations, opt-in `controller.podDisruptionBudget` (`enabled: false`, `minAvailable: 1`), opt-in `daemon.dropSysAdmin`, and Linux/amd64 scheduling ([#166](https://github.com/yasindce1998/Warmor/pull/166), [#169](https://github.com/yasindce1998/Warmor/pull/169), [#178](https://github.com/yasindce1998/Warmor/pull/178)). Default `auditMode: true`, `cgroupFilter: auto`; enforcement requires explicit node-wide confirmation. Optional controller, validating admission webhook (WarmorPolicy/ClusterWarmorPolicy CREATE/UPDATE) and single-writer `warmor-server` Deployment modes are render-tested. `kind-e2e.sh` exercises standalone install/readiness/metrics, HA `controller.replicas=2` with `Lease` leader election, PDB, failover, `emitEvents`, `WarmorPolicy` and `ClusterWarmorPolicy` CR **Published**, live admission webhook rejection/acceptance (`failurePolicy=Fail`) ([#178](https://github.com/yasindce1998/Warmor/pull/178)), and single-writer `server.enabled=true` mTLS deployment, RWO PVC bind, daemon registration metric, and `:9091/metrics` ([#179](https://github.com/yasindce1998/Warmor/pull/179)) | `kind` is single-node installation/reconciliation/webhook/HA-failover/server-smoke evidence, not BPF-LSM workload isolation or verified termination; `nodeReceipts` and `signedPublication` modes are not yet exercised end-to-end in `kind` on `main`. `daemon.dropSysAdmin` is render-tested only on `main`. Real-node CNI/capability/namespace/architecture tests remain. Auto includes system/Warmor pods; hostNetwork policy is CNI-dependent. Webhook validates policies only (not Pods), admits selectors with a warning, and defaults to `failurePolicy: Ignore`; server mode is single-replica local state, not HA |
| `WarmorPolicy` controller (`controller.enabled`) | Partial: publication default; receipt opt-in in this integration | Validates/compiles accepted unscoped CRs into one node-wide artifact; publishes bytes, accepted sources and optional nonreusable publication epoch atomically. Optional admission webhook performs the same spec validation at apply time. Invalid edits retain prior accepted contributions. Opt-in `coordination.k8s.io/v1` `Lease` leader election (`--leader-election`, `controller.replicas`, `controller.leaderElection.*`) and `controller.podDisruptionBudget` (`enabled: false`, `minAvailable: 1`) support active-passive HA with standby `/ready` kept `200` for co-located webhooks ([#167](https://github.com/yasindce1998/Warmor/pull/167), [#178](https://github.com/yasindce1998/Warmor/pull/178)); `kind-e2e.sh` exercises 2-replica `Lease` acquisition and failover ([#178](https://github.com/yasindce1998/Warmor/pull/178)). Opt-in `--emit-events` / `controller.emitEvents` posts sanitized best-effort `core/v1` `Event`s on status transitions ([#168](https://github.com/yasindce1998/Warmor/pull/168)). Opt-in cluster-scoped `ClusterWarmorPolicy` (`cwp`, `--cluster-policies`, `controller.clusterPolicies.enabled: false`) shares the same validation/compilation pipeline with merged single `ClusterRole` RBAC, webhook cluster route, and Events in `ConfigMapNamespace` ([#171](https://github.com/yasindce1998/Warmor/pull/171)). Default remains Validated/Compiled/**Published** with `Applied=Unknown`, `Ready=False` | Explicit authenticated receipts can set Active/Applied only for every required authorized node with fresh exact-epoch/digest/ABI/build-claim evidence; enforce `receiptExpiresAt`. Self-report, **not every-node enforcement/attestation**. All non-nil selectors remain **Pending**. Off by default; `ClusterWarmorPolicy` refuses `nodeReceipts` and `signedPublication`; leader election is incompatible with `signedPublication` (node-pinned `hostPath` ledger) and multi-replica `nodeReceipts`. Default publication is an unsigned mutable ConfigMap, and an opt-in signed envelope (`--publication-*` flags, see [controller publication trust](design/controller-publication-trust.md)) is available but not the default. Fleet/signed-intent combination is rejected. See [receipt boundaries](design/authenticated-node-receipts.md) |
| `deploy/kubernetes/warmor-daemonset.yaml` | Experimental | A raw (non-Helm) DaemonSet for server-managed agents: real daemon flags, mTLS certs from a secret, policies persisted under `/var/lib/warmor` and bootstrapped from the image's baked policy via `--policy-fallback` | Not exercised by CI (the Helm chart is the tested path and can deploy a single-writer server with `server.enabled`); the mTLS secret and a reachable `warmor-server` must exist first |
| `warmor-oci-hook` (CRI-O / OCI hook) | Experimental | Posts start/stop bindings to the policy server | Not the verified CRI coordinator or a workload-routing path; stored bindings do not enable per-container enforcement. Use only within its documented trust/development limits |
| Per-container policy, containerd integration (`--containerd-socket`, `--per-container-policy`) | Missing | `internal/container` (runtime detection, containerd monitor) is library-only | No flags exist |
| Verified workload identity/coordinator/selection preparation | Library-only | `internal/workload` and coordinator provide immutable verified views and bounded CRI/Pod lifecycle adapters; manifest defines explicit baseline/unknown/host composition, with compiler-7 compatibility restored by #41; preparation-only `RouteWithView`, `ActionLease`, and `CommitFence` revalidate epoch, manifest digest, freshness, lifetime, and selection digest and serialize commit/revocation orderings ([#155](https://github.com/yasindce1998/Warmor/pull/155), [#173](https://github.com/yasindce1998/Warmor/pull/173)) | No daemon/controller/enforcer/kernel wiring or event-time lifetime producer. Runtime PID/exclusive-cgroup ownership assumptions require independent validation; selectors remain Pending. See [coordinator boundaries](design/node-workload-coordinator.md) |

## 6. Security intelligence features

| Feature | Status | What works today | Known gaps |
|---------|--------|------------------|------------|
| Supply-chain integrity (`warmor-integrity-scan`, `--integrity-db/--integrity-mode`) | Shipped | Offline scan/verify (`--all` for the whole rootfs). In-kernel exec check: a sleepable LSM program hashes each exec with IMA and refuses unlisted SHA-256s (enforce) or reports them (audit) | VM-tested on IMA-enabled 6.1 and 6.18 kernels built in CI (`ci/kernel/`). Needs `CONFIG_IMA` and IMA hash SHA-256 (checked at startup). Does not cover mmap'd libraries or interpreted scripts passed as arguments. Global allowlist; restart to update. |
| Container escape detection | Shipped | `--escape-detect=alert\|deny`: 7 patterns on real hook data (mount source, ptrace target cgroup, runtime socket connects), scoped to container cgroups; `warmor_escape_alerts_total` | Detection is after the fact (deny terminates the process). Relative-path `/proc/*/ns` opens and non-standard runtime socket paths are not matched. |
| Temporal policies | Shipped | YAML `temporal:` blocks are evaluated inside the compiled WASM policy with the event's time and container age (from the cgroup's oldest process) | See the policy engine row above and [Temporal Policies](temporal-policies.md#limits) |
| Attack graph (MITRE ATT&CK) | Partial | `--attack-graph` correlates events and exports bounded graphs/gauges; idle pruning and capacity eviction bound retained state | Runtime exit/removal identity is not wired; PID/cgroup reuse before expiry remains ambiguous. Bounds/TTL are not authoritative runtime inventory. See [lifecycle contract](../internal/attackgraph/LIFECYCLE.md) |
| Blast radius | Shipped (metrics) | `--attack-graph` also feeds the container-relationship graph; `warmor_blast_radius_reachable{cgroup}` per container | Remote/volume resolution is not implemented, so edges (and the metric) are mostly 0 until container runtime integration lands |
| Pattern matcher helpers (glob/regex) | Library-only | `internal/patterns` | Not wired |
| Network filter (`NetFilter`) | Library-only | `internal/enforcer/netfilter.go` | There are no flags to configure it |
| Process sandbox (`ApplySandbox`) | Library-only | `internal/enforcer/sandbox*.go` | Nothing calls it |

## 7. Other platforms

| Platform | Status | What works today | Known gaps |
|----------|--------|------------------|------------|
| Windows (ETW) | Experimental (beta) | ETW consumer for process, network and file events, tested on a real Windows CI runner. Denials are detect-then-`TerminateProcess` (PID reuse checked). Runs as a Windows service. | Termination happens after the fact |
| Windows (eBPF-for-Windows) | Experimental | Programs and loader are written against the official SDK | The native programs and driver have **never been built or run in CI**. Kernel blocking is unverified. |
| macOS (ESF) | Experimental (detection only) | Process exec, file open/create/write/unlink and UNIX-socket connect events. The cgo client compiles against the macOS 11.3 SDK headers | **Every AUTH event is answered ALLOW**, so nothing is blocked. No IP network events (ESF has none). Not run on macOS hardware, so the ESF entitlements and runtime path are unvalidated. New macOS releases are tools-only and omit the daemon; cgo-disabled daemons cannot start ESF. |

## 8. Historical performance — not remeasured for this snapshot

Measured 2026-10-15 on the then-current implementation, with the harness described in
[PERFORMANCE.md](PERFORMANCE.md) (methodology, raw output, caveats). One
otherwise idle laptop under WSL2; kernel numbers are from a nested
KVM VM, not bare metal. "Declared" policies export `warmor_fields_read`
(every compiled YAML policy); "undeclared" ones do not (the test fixture and
every Rust crate under `policies/`).
Cache, activation, runtime and sink behavior have since changed. These retained
numbers are **not measurements of `99eb25a`**, a current pod-limit benchmark, or
proof of a production budget. No performance tests were run for this docs update.

| Metric | Design target | Historical result (2026-10-15) |
|--------|---------------|------------------|
| P95 evaluation latency | <100 µs | Hit: 1.2–1.3 µs. Miss: 32 µs (YAML), 38 µs (fixture), 55 µs (Rust `advanced` crate) |
| Kernel fast path (BPF map hit) | <1 µs | BPF program run time 0.07–0.11 µs (connect), 0.34–0.82 µs (exec); connect syscall +0.07 µs. Sending an event costs 0.4–1.6 µs; events reach userspace in batches, up to 5 ms later. `file_open` always sends one |
| Decision cache hit rate | >90% | 95.4% declared, 0% undeclared, on a synthetic stream of short-lived processes |
| Daemon memory | <50 MB | Not met: 60–104 MB RSS declared, 105–128 MB undeclared (in-process harness, lineage tracker full) |
| CPU overhead | <5% | 10k events/s: 11% of one core (0.8% of 14 threads) declared, 83% of one core for the undeclared fixture; the undeclared Rust crate did not keep up (9.2k achieved) |
| Throughput | 100k events/s | 175k events/s declared; 41k (fixture) and 24k (Rust crate) undeclared |

## 9. Remaining release gates

See the [readiness checklist](PRODUCTION_READINESS_CHECKLIST.md) for open items
and current release blockers. Targeted VM outcomes do not close the default
activation, workload routing, real-cluster, rollback, recovery or soak gates.
