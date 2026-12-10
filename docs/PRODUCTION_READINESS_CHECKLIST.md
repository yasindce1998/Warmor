# Production-readiness checklist

**Warmor is not production-ready.** The target is a workload-scoped Linux and
Kubernetes beta. The [original plan](PRODUCTION_READINESS_PLAN.md) defines the
acceptance gates; [feature status](STATUS.md) lists implementation and evidence.
Merged status below is current through the merge of PR #97 (`06e82d4`, 2026-12-08).
Local qualification is called out separately from hosted evidence.

## Gate 1: standalone Linux enforcement — partial

- [x] Strict policies, real argv/operation matching, and invalid WASM verdicts
  rejected before caching or kernel writeback.
- [x] Exact structured kernel keys, global audit override, pidfd-verified
  termination, and distinct decisions, prevention and termination outcomes.
- [x] [Whole-daemon prevention and termination](https://github.com/yasindce1998/Warmor/actions/runs/46586891535)
  passed on stable and 6.1.188. [Generation reload/recovery and hook tests](https://github.com/yasindce1998/Warmor/actions/runs/46586891469)
  passed on 6.1.188 and 6.18.53. [Supervised host tests](https://github.com/yasindce1998/Warmor/actions/runs/46586891603)
  passed in both map modes with signed policy artifacts.
- [x] Tracepoint drop counters, capture-quality flags and policy controls,
  bounded tracepoint/LSM correlation, and opt-in refusal on LSM event loss.
- [ ] Resolve the default reload's allow-on-miss window. Atomic activation is
  opt-in; prove recovery across crashes and resolve its incompatibility with
  signed fleet assignments and acknowledged telemetry before expanding support.
- [ ] Qualify compilation resource isolation for deployment. Hermetic builds
  and supervision do not establish hard CPU/RSS limits on the default path.
  [PR #78](https://github.com/yasindce1998/Warmor/pull/78) propagates caller
  cancellation through toolchain probes and YAML compilation.
- [ ] Qualify coverage beyond literal path identities and existing socket hooks.
  Inode/content/mount-namespace identity and `sendto`/`recvfrom` are not covered.

## Gate 2: workload-scoped Kubernetes beta — blocked

- [x] Audit-first Helm profile, posture/probe checks, dynamic cgroup discovery,
  controller last-known-good publication and kind smoke coverage.
- [x] Opt-in authenticated receipts for exact loaded publications. They are node
  self-reports; default CR status describes publication.
- [x] Verify opt-in audit receipts on two real Kubernetes nodes for one stack.
  The [local K3s acceptance run](design/authenticated-node-receipts.md#local-k3s-evidence-2026-12-03)
  covered chart/CRD upgrade, invalid edit recovery, controller downtime, and
  loss and replacement of a required daemon. A separate API connectivity
  outage expired receipt evidence and required fresh reports after recovery.
  In-place ConfigMap restore recovered the exact accepted source and artifact
  with a new epoch; correcting the desired spec required fresh receipts.
- [x] Verify [K3s control-plane stop/start and SQLite datastore restore](design/authenticated-node-receipts.md#local-k3s-sqlite-recovery-2026-12-03)
  on the same two-node stack. Recovery required fresh reports for the restored
  publication, and a write made after the backup did not survive.
- [x] Compare the [exec event cgroup ID with the host cgroup v2 inode](design/node-workload-coordinator.md#check-cgroup-id-mapping-on-a-real-node)
  for nonroot pods on both nodes. This does not prove runtime ownership or
  event-time lifetime.
- [x] Exercise [event-time cgroup tokens](design/node-workload-coordinator.md#probe-event-time-cgroup-tokens-on-a-real-kernel)
  through rotation, revocation, rebinding and deletion on both nodes. The
  merged probe is test-only; no daemon loads it.
- [x] Merge the [publication precondition fix](https://github.com/yasindce1998/Warmor/pull/94).
  The controller reads the ConfigMap resourceVersion before listing desired
  policies, so a competing write invalidates the original reconcile's update.
- [x] Merge the [signed publication design](https://github.com/yasindce1998/Warmor/pull/96).
  The opt-in implementation and its qualification are tracked separately below.
- [ ] Qualify signed controller publication recovery and writer handover. Merged
  [PR #97](https://github.com/yasindce1998/Warmor/pull/97) has
  [local two-node audit evidence](design/controller-publication-trust.md#local-k3s-signed-controller-and-receipts-drill)
  for explicit enrollment, same-WASM signer rotation, and fresh authenticated
  exact-publication receipts after an orderly controller restart. The
  [signed ConfigMap rollback drill](design/controller-publication-trust.md#local-k3s-signed-configmap-rollback)
  rejected stale bytes after writer replacement and restored fresh quorum from
  the saved exact current publication. The [same-host signed SQLite drill](design/controller-publication-trust.md#local-k3s-signed-sqlite-rollback)
  also rejected the restored stale publication and required manual recovery of
  the newer desired input and exact bytes before fresh quorum. The
  [unsigned-to-signed migration drill](design/controller-publication-trust.md#local-k3s-unsigned-to-signed-migration)
  preserved policy identity and required explicit enrollment of the existing
  worker before fresh signed quorum. The [same-host writer exclusion drill](design/controller-publication-trust.md#local-k3s-writer-exclusion-on-one-host)
  rejected a second controller using the live ledger. The
  [missing-journal drill](design/controller-publication-trust.md#local-k3s-missing-journal-repair)
  rejected a stale API precondition, restored the exact reservation from the
  ledger and regained fresh quorum after receipt expiry. A
  [planned cross-host handover](design/controller-publication-trust.md#local-k3s-planned-writer-handover)
  rejected a stale write, transferred the exact ledger, and regained fresh
  quorum before the destination advanced the publication. The
  [opposite write order](design/controller-publication-trust.md#local-k3s-stale-operator-fence-update)
  returned HTTP 409 to the operator and preserved the winning publication and
  ledger. A [released-binary upgrade](design/controller-publication-trust.md#local-k3s-upgrade-from-released-v042)
  from published `v0.4.2` to local `d38cf84` reached fresh two-node quorum on
  both versions and preserved object identities; publication stayed unsigned.
  The [three-node admission drill](design/controller-publication-trust.md#local-k3s-new-node-admission-during-publication)
  advanced the publication before enrollment, admitted only the observed
  receipt source and named Node, then verified fresh `Active 3` and three
  matching durable checkpoints. In the [signed rollback refusal drill](design/controller-publication-trust.md#local-k3s-signed-mode-binary-rollback-refusal),
  the released binaries failed to start with the signing flags retained;
  restoring the compatible images regained fresh quorum for the exact
  publication. The [missing-ledger drill](design/controller-publication-trust.md#local-k3s-missing-writer-ledger-refusal)
  verified startup refusal with an intact ConfigMap and fresh quorum after
  restoring the exact ledger. A [same-host SQLite rollback across handover](design/controller-publication-trust.md#local-k3s-rollback-of-the-writer-assignment)
  restored the old marker with both writers stopped. The approved destination
  rejected it, then regained fresh quorum after the operator reinstated the
  approved assignment. Exact publication bytes, the ConfigMap UID and both
  ledgers were unchanged. In a [paused-source drill](design/controller-publication-trust.md#local-k3s-paused-source-fence-refusal),
  the same task resumed after receipt expiry and rejected the new assignment.
  The destination started only after source exit and ledger transfer. A
  [signed image-skew drill](design/controller-publication-trust.md#local-k3s-skew-between-signed-capable-builds)
  with local `ca71c71` and `d38cf84` builds kept signing enabled and the optional
  writer fence disabled. The older writer advanced the publication with mixed
  daemon versions, and returning to the newer images preserved the exact
  payload and checkpoints. A [same-image Helm rollback](design/controller-publication-trust.md#local-k3s-helm-rollback-to-unsigned-audit)
  removed signing configuration and reached fresh **unsigned** `Active 2`.
  Reapplying signed configuration recovered fresh signed quorum without
  changing the saved payload or checkpoints. In a separate [guarded rollback](design/controller-publication-trust.md#local-k3s-helm-rollback-with-a-signing-argument-guard),
  the API denied both unsigned workload patches. Helm recorded a failed revision
  while the live signed Pods retained the exact publication and fresh quorum.
  The [writer VM crash drill](design/controller-publication-trust.md#local-k3s-writer-vm-crash-and-same-disk-recovery)
  cut power to the worker after sequence 3 reached quorum. Receipts expired
  while the API stayed up. The writer recovered fresh quorum on the same disk
  without changing the publication or checkpoints. Production downgrade
  prevention, restores that can restart an old writer, stale in-flight
  requests, permanent source loss, skew between published signed releases and
  with the writer fence enabled, recovery without exact bytes, and power loss
  during commit or at the storage host remain open.
- [ ] Wire verified runtime identity and policy selection into event-time
  userspace and kernel routing. [Two-node observations](design/node-workload-coordinator.md#observe-runtime-placement-on-two-k3s-nodes)
  matched full container IDs to separate systemd scopes before and after Pod
  recreation. Exclusive runtime ownership and event-time action fencing are
  still unverified. Every pod selector stays `Pending`.
- [ ] Prove real multi-node outcomes for selected and unrelated nonroot pods,
  including creation/deletion, identity churn, restarts, API outage and chart/CRD
  upgrades. Cover supported runtimes, CNIs, cgroup drivers and architectures.
- [ ] Qualify recovery across supported Kubernetes stacks. Address the
  controller's unsigned mutable publication and single-writer operation.

## Gate 3: production fleet — partial

- [x] Agent principal binding, authenticated TLS, durable local fleet state,
  full revision identity, activation acknowledgement and manual rollouts.
- [x] Opt-in signed assignments with replay protection and bounded canary
  decision-telemetry APIs.
- [ ] Verify automatic rollback end to end using attributable, acknowledged
  outcomes. No automatic rollback actuator is enabled.
- [x] Document [manual rollback and acknowledgement checks](POLICY_SERVER_STATE.md#recover-a-failed-fleet-rollout).
- [x] Verify authenticated snapshot restore and manual abort with two daemons in
  separate cgroups in one Linux VM. The
  [generation VM suite](../tests/integration/README.md#fleet-backup-restore-and-manual-abort)
  passed on [Linux 6.1.188 and 6.18.53 after merging #75](https://github.com/yasindce1998/Warmor/actions/runs/46674538718).
  It checks fresh revision acknowledgements, exec outcomes, and persistence of
  the reverted policy across a canary restart with the server offline.
- [x] Verify [legacy fleet assignment recovery across two real nodes](POLICY_SERVER_STATE.md#local-two-node-legacy-recovery).
  The separate host-service drill used the K3s guests and independent nonroot
  exec outcomes in private cgroups.
- [ ] Verify multi-node recovery with signed fleet assignments and qualify the
  Kubernetes deployment and persistence model for fleet mode.
- [ ] Qualify the single-writer store for the expected fleet size. The
  [durable heartbeat microbenchmark](POLICY_SERVER_STATE.md#measure-durable-heartbeat-cost)
  measures serial transactions. [PR #81](https://github.com/yasindce1998/Warmor/pull/81)
  added an [authenticated HTTPS load test](POLICY_SERVER_STATE.md#measure-authenticated-heartbeat-bursts)
  with retained revisions and acknowledgement checks after reopening the store.
  The recorded loopback run is a local baseline. Measure tail latency and errors
  with realistic traffic and retained history on the target filesystem.
- [ ] Measure load, loss and soak budgets under actual pod limits. Recordings
  and drop counters provide partial evidence; sinks remain best-effort.

## Release controls

- [x] Same-run tested artifacts, native archive and image smoke tests, scans,
  SBOMs and provenance. The latest published release is
  [v0.4.2](RELEASE_SUPPORT.md#release-history-note--v041-skipped-v042-current).
- [x] Merge the Debian overlay refresh in [PR #74](https://github.com/yasindce1998/Warmor/pull/74)
  after both controller scans passed in [Release validation](https://github.com/yasindce1998/Warmor/actions/runs/46582627010)
  at `eae8f41`. The [previous scheduled run](https://github.com/yasindce1998/Warmor/actions/runs/46450538237)
  predates this fix.
- [x] Wire both publishers to the exact-tag LSM, daemon and supervised-host
  outcomes. The [hosted PR run](https://github.com/yasindce1998/Warmor/actions/runs/46582626909)
  built Linux 6.1.188 on a cache miss, downloaded the same-run artifact, and
  passed the daemon outcomes.
- [x] [PR #80](https://github.com/yasindce1998/Warmor/pull/80) switched required
  outcome VMs to checked-in BPF inputs. At the PR head, the hosted
  [generation, hook and IMA](https://github.com/yasindce1998/Warmor/actions/runs/46713258779),
  [standalone daemon](https://github.com/yasindce1998/Warmor/actions/runs/46713258806)
  and [supervised Host](https://github.com/yasindce1998/Warmor/actions/runs/46713258652)
  checks passed. Independent Clang regeneration checks also passed.
- [x] [PR #82](https://github.com/yasindce1998/Warmor/pull/82) gates the Linux AMD64
  archive upload on verifier and standalone outcomes with the extracted daemon.
  The [hosted PR job](https://github.com/yasindce1998/Warmor/actions/runs/46716525373/job/142894509493)
  passed on Linux 7.2.2; the downloaded archive and extracted daemon matched the
  digests in the retained VM evidence. Local archive runs also passed on Linux
  6.1.188 and 6.18.53. The supervised Host gate uses a separate test-only build;
  packaged Host execution is still unverified.
- [x] Verify the Debian `linux-libc-dev` pin in the native controller image gates.
  Both AMD64 and ARM64 image smoke tests and fixable HIGH/CRITICAL vulnerability
  scans passed in the [PR Release run at `625fee3`](https://github.com/yasindce1998/Warmor/actions/runs/47840425216).
  The separate [LSM PR workflow](https://github.com/yasindce1998/Warmor/actions/runs/47840424923)
  passed at that head. The Release workflow did not pass overall: the macOS
  ARM64 build was cancelled before runner assignment. All three tag-only Linux
  gates and both publishers were skipped.
- At exact PR head `d0096ff`, [PR Release validation](https://github.com/yasindce1998/Warmor/actions/runs/47863470346)
  passed with 14 successful jobs, and the three tag-only Linux gates and both
  publishers skipped. The separate hosted [LSM](https://github.com/yasindce1998/Warmor/actions/runs/47863469817),
  [standalone daemon](https://github.com/yasindce1998/Warmor/actions/runs/47863469856),
  [supervised Host](https://github.com/yasindce1998/Warmor/actions/runs/47863469617),
  CI, Windows, and macOS workflows passed at the same head. This is PR
  qualification for that commit.
- [ ] Validate the new publishing gates on an authorized release tag. The tag
  calls and publishers are intentionally skipped by PR validation.
- [ ] Configure and verify protected branches and immutable release tags. GitHub
  reported unprotected `main` and no repository rulesets on 2026-12-03. See
  [repository prerequisites](RELEASING.md#mandatory-repository-prerequisites).
- [ ] Qualify native Windows eBPF and macOS ESF before advertising blocking on
  those platforms. Native ARM64 artifact smoke tests do not establish ARM64
  Kubernetes enforcement.
