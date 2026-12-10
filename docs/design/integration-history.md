# Integration and review history

This page consolidates historical, frozen integration and review records. They
are **audit evidence**, not current design specifications: each entry is pinned
to an old commit, records conflict resolutions and validation results at that
point, and must not be read as a claim about current main or as a production or
CI clearance. Current contracts live in [STATUS.md](../STATUS.md) and the live
design docs it links (for example [generation activation](generation-activation.md),
[supervised host activation](supervised-host-activation.md),
[authenticated node receipts](authenticated-node-receipts.md) and
[policy activation](policy-activation.md)).

Log paths under `/tmp/opencode/...` are ephemeral historical artifacts; the
narrative and pins below are the durable evidence.

## Index

| Area | Source | Base → head / reviewed pins | Evidence status |
|---|---|---|---|
| Compiler subprocess / signed main | PR #52, #60 | `98d2b90` → `33151a5`; `ce1d5ab` → `4290664`; `fd83a1d` → `dd38e91` | Local tests/lint passed; fresh remote CI still required |
| Controller / Kubernetes safety | PR #31, #32, #30, #34 | `9ea4594`, `1e49aa7`, `78471f6`; merge `1ffc00f` | Clean sequential runs passed; no cluster or live BPF |
| Durable fleet and activation | PR #31, #38 | `9ea4594` → `1e49aa7`; review `b80dfef` | 74.9% coverage; Windows/macOS native reruns still required |
| Signed assignments onto main | PR #49, #40 | `9297209`; `8634b22` → `09fdce9`/`061685e` | Local tests and cross-compiles passed; no native OS execution |
| Node receipts onto `971471e` | PR #57, #47 | `40de5eb` + `971471e` | Local full/race/lint and 10 repeated race runs passed |
| Supervised host clean handoff | PR #53 | `d942187` + `971471e`; merge `8469c53`; `cdb10ac` | 26 packaging tests, 171 hash comparisons; VM matrix still mandatory |
| Supervised host outcome packaging | PR #53 | `5010198`; `399f605` lineage | Broad normal/race runs **failed** under load; no VM/enforcing daemon |
| Held-load concurrency proof | PR #53 | `399f605` → `5ed1817` | Focused probes only; no broad-green or VM claim |
| Supervised evaluator integration with main PR40 | PR #40 (supervised evaluator) | `cee01e7` source; main merge `02c8258`; validation `6b53f74` | Frozen record; see section 9 |
| Supervised evaluator shutdown integration | PR #53 lineage | `9d7183f`; merge `7c2bcbc`; validation `c9cbb7c` | Frozen record; see section 10 |
| PR53 supervised Host outcome gate integration | PR #53 | `5ed1817`, `399f605`, `aaf328e`, `9cb5694` | Frozen record; see section 11 |
| Supervised host: signed/manifest main conflict integration | PR #53, #41 | `98d2b90`; refresh to `ce1d5ab` | Frozen record; see section 12 |
| Node receipt integration review delta | PR #57, #47 | `8b149ee`, `ce1d5ab`; reconciliation `40de5eb` | Frozen record; see section 13 |
| Supervised evaluator integration checkpoint | PR #40 lineage | `22cc85e` base; `480d5d6`, `c1dc1dd` | Frozen record; see section 14 |
| Whole-daemon generation gate validation | PR #51 lineage | `3bf1b26`, `2dc6784`, `54d9ea5` | Frozen record; see section 15 |
| Compiler artifact publication merge/port notes | PR #52, #60 | `5cf6db5`, `c216cd3`, `971471e` | Frozen record; see section 16 |

---

## 1. Compiler subprocess / signed-main integration

### Review scope and conflicts

- Merge `fd83a1d` into `dd38e91` contained only main's status/readiness docs and
  PR #56 WASM fixture changes. The single conflict was the equivalent comment
  above `TestPoolReplacementPinnedToOriginalModule`; main's entire
  `initialization_test.go` was kept, including its stricter allocator-specific
  assertions. No production or timeout-budget changes.
- Merge `ce1d5ab` into `4290664` was automatic (no textual conflicts), bringing
  main's kernel/manifest integration, the compiler-7 manifest pin and
  timing-fixture corrections. The earlier compiler-pin blocker below is
  historical and resolved by main.
- Merge `98d2b90` into compiler tip `33151a5` had one textual conflict: the
  `internal/compiler/build.go` import block. `policybuild` from main was
  retained and the old `time` import dropped, because process ownership and pipe
  deadlines live in the subprocess helper. The signed-main metadata append
  merged without conflict.

### Preserved contracts

- `BuildOptions.Context`, bounded target discovery, the shared captured-output
  budget and the pre-publication cancellation check remain active: a timed-out
  or over-output Cargo process cannot become a successful artifact by writing a
  valid WASM file and exiting zero.
- `Build` appends `policybuild.Metadata{Compiler: Identity, DefaultAction: ...}`
  after Cargo succeeds and before returning success. `Version` is `7`,
  `Identity` is `warmor-yaml/7`.
- Production subprocess helpers are byte-for-byte unchanged from `33151a5`:
  Linux/Darwin own a fresh process group, use non-reaping `waitid`, check
  ownership before signaling and signal before reaping; Darwin's zombie-only
  `EPERM` and auto-reap checks remain. Windows remains parent-only.
- Signed assignment verification, allowed compiler/digest checks, durable
  authorization, activation/publication and pool-captured artifact identity come
  from main. Metadata is an artifact-signed declaration, not proof of trusted
  compiler provenance.

### Test adjustment and validation

The injected fake Cargo was changed from emitting the invalid string
`fake wasm` to a valid empty WASM module; flood/slow-output fixtures also write
valid WASM so their "destination untouched" assertion is stronger. Main's
`TestCompiledAssignmentRetainsBuildContextSafeIdentifierAndMetadata` loads the
built artifact, constructs a pool and checks digest, ABI 3, compiler-7 identity
and deny posture.

Validation used Go 1.26.11 with `GOMAXPROCS=2`, package parallelism `-p 2` and
`WARMOR_REQUIRE_CARGO=1` for tests:

```sh
GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2 WARMOR_REQUIRE_CARGO=1 go test -p 2 -count=1 ./...
GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2 WARMOR_REQUIRE_CARGO=1 go test -race -p 2 -count=1 ./...
GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2 GOFLAGS=-p=2 golangci-lint run --concurrency=2 --timeout=5m
```

Native Darwin regressions and actual Cargo/WASM contracts passed for `d05496b`
(26 checks); `33151a5` had 26 checks before this merge. Those are historical
results, not evidence that the merge commit passed native CI. The focused
signed/Cargo/metadata selection passed three times with real Cargo. An initial
run without a `GOMAXPROCS` cap hit unrelated 30/50 ms WASM initialization and
evaluation deadlines under host load; no deadline settings were changed.

### Historical blocker (resolved by `ce1d5ab`)

At `98d2b90`, `manifest.SupportedCompilerVersion` was pinned to `"6"` while
signed main had bumped `compiler.Version` to `"7"`, so the full manifest suite
rejected setup with `unsupported manifest version, generation, compiler,
composition or posture`. This integration did not weaken the fail-closed check;
the workload owner reconciled the explicit pin. A full non-race run also hit
`TestHandleEvent_PolicyLog`'s 50 ms evaluation deadline and
`TestCPURlimitKillsOwnedWorker`'s wall-clock deadline under shared-host load.
No production or test deadlines were edited.

---

## 2. Controller / Kubernetes safety integration

Starts at `origin/main` `9ea4594`; after combining the controller and Kubernetes
tasks, main `1e49aa7` (PR #31 signaling/outcomes) was incorporated. Worktree
`.worktrees/controller-k8s-integration`, branch
`fix/k8s-controller-safety-integration`; no push, PR or main merge was part of
this work.

### Imported commits

| Original | Cherry-pick | Purpose |
|---|---|---|
| `625c4ba` | `46a6f0e` | Compiler subprocess cancellation and failed-crate cleanup |
| `5c76e19` | `6d1c695` | Durable accepted-source journal and verified publication |
| `d68b86e` | `c4918df` | Controller restart/failure/identity tests |
| `7389eed` | `33444b5` | Publication-only status and recovery documentation |
| `ee96d4d` | `63ca5b3` | Immutable publication, snapshot privacy and scope tests |
| `a2bea94` | `52d4b42` | Exact pod cgroup reconciliation and local runtime readiness |
| `a7a29f0` | `7577fb9` | Validated chart posture and selected-policy binary deployment |
| `1da0e2c` | `5e6ae44` | Scope recovery and cluster-free deployment guard tests |

All eight applied without textual conflicts. Merge `e25546c` incorporated
`1e49aa7` cleanly. Merge `1ffc00f` incorporated main `78471f6` (PR #32 isolated
sinks, PR #30 dashboard safety, PR #34 canary analysis); its only conflict was
the daemon flag declaration block — both dashboard bind/auth flags and the
metrics/cgroup flags were retained.

### Follow-ups and resolutions

- Kind applies the additive CRD before controller upgrade and waits for both
  `phase=Published` and `Published=True`, never `Applied=True`. The aggregate
  audit-decision counter is a smoke signal, not authenticated digest evidence.
- CRD migration contract tests check serialized status field types, retained
  legacy fields/phases, condition enum and status subresource. No live admission
  or pruning migration was run.
- A real cargo/WASM test serializes the accepted-source journal, restarts with
  an invalid update and unproven legacy application status, evaluates retained
  deny semantics, then recompiles with another source and checks that deny.
- Real YAML/WASM deploy-helper tests validate exact artifact bytes, the
  content-addressed ConfigMap, mount reference, validator and daemon paths using
  kubectl **client** dry-run and Helm rendering. They never deploy a DaemonSet.
- Controller port 9091 serves real liveness, recent-successful-local-reconciliation
  readiness and private-registry metrics; probes, pod scraping and ingress are
  wired separately from daemon metrics. Reconcile failures, staleness and
  shutdown withdraw readiness; a healthy controller is not node-applied proof.
- The daemon projection includes only `policy.wasm`, not accepted-source history.
- Any non-nil selector (including `{}`) stays Pending; tests cover new sources
  making no contribution and restart retention of an old accepted unscoped
  generation. This does not enable selector enforcement.
- All four Linux monitor loops retain raw `KernelTimestampNS` through delivery;
  missing timestamps remain zero. Independent review found wrapped `ENOENT`
  misclassified by `os.IsNotExist` after `ResolveCgroupID`; discovery now uses
  `errors.Is(err, fs.ErrNotExist)`.

### Validation and boundaries

Runs used `GOMAXPROCS=2`, `GOFLAGS=-p=2`, `TMPDIR=/tmp/opencode` and
`WARMOR_REQUIRE_CARGO=1`, with `go test`, `go test -race`, `go vet`, `bash -n`
on the three scripts and four strict `helm lint` profiles (default, controller,
enforcement values, controller+enforcement). The only Helm advisory was the
recommended chart icon. Final settled-tree runs passed and were rerun after
merge `1ffc00f`; an earlier background race invocation overlapped the requested
main merge, produced mixed-tree build failures and is **superseded**, not counted
as passing evidence. No cluster was created/contacted and no live daemon/BPF
enforcement ran. Real-node CNI, cgroup inode identity, PID signaling and LSM
outcome gates remained unverified.

### Coordinator handoff / unresolved work

- Node acknowledgement: no authenticated per-node exact-digest ack path;
  `Applied=Unknown`, no `nodesApplied`/`lastApplied`, no active digest.
- Signing: mutable controller ConfigMaps are unsigned; SHA-256 is integrity, not
  writer authentication. Cache eviction and leader election remained open.
- Scoping: auto includes Warmor/system pods and has discovery lag; selectors stay
  Pending; source namespacing is not workload isolation and map updates are not
  atomic across maps.
- Activation was excluded from this integration and had to be re-tested against
  its overlapping daemon/enforcer changes.
- Independent owner review reported no new severe controller blockers, not an
  unconditional clean bill of health.

---

## 3. Durable fleet and activation integration

Branch `fix/durable-policy-activation`, worktree
`.worktrees/fleet-activation-integration`; started at `9ea4594`, then merged
`1e49aa7` (PR #31). No source task branch was changed; no push, PR, main merge,
live cluster or host-enforcing daemon was used.

### Cherry-picks

| Source | Integrated | Subject |
|---|---|---|
| `5874b6e` | `d4d8374` | Atomic fleet persistence and runtime binding ownership |
| `3e39f07` | `a613533` | Durable state and TLS in production startup |
| `d917c14` | `091cc8e` | Full revision identity and activation retry |
| `ba5e6ba` | `396785a` | Drain evaluator generations before activation/retirement |
| `dff3491` | `c7a3bb2` | Publish immutable policy/signature pairs after activation |
| `8beb77f` | `76eda82` | Revision, drain and pair regression tests |
| `9265fca` | `0568fd8` | Revision acknowledgement/store integration |
| `a60f59d` | `11b3fa0` | Durable acknowledgement tests |
| `724decb` | `e1a91fa` | Reject ambiguous conditional revision matches |

Two conflicts were confined to the heartbeat implementation in
`internal/policyserver/store.go`; the combined implementation routes the legacy
heartbeat through `HeartbeatRevision`, retaining full-identity semantics and the
fleet transaction boundary. Follow-up commits: `9792dd7` (remove temporary
adapters, direct `RegisterAgentChecked`/`mutateLocked`), `06f006c` (durable tests,
capacity/write errors, restart recovery, signed-pair retry, new default-deny API
assertions), `5376e41` (merge main `1e49aa7`), `3e7019b` (bound new
acknowledgement fields, reject unbootable fleet YAML), `f206fe1` (process-action
drain/outcome preservation, metadata rollback, YAML rejection, post-replacement
recovery).

### Verified contracts

- The client compares `(policy_id, version, wasm_hash)`, verifies downloaded
  bytes and advances active identity only after the activation callback succeeds.
- Registration failures return HTTP 503, not `200 null`; capacity and
  re-registration failures are checked at the handler.
- Heartbeat success requires persistence of active identity and activation
  error. A failed snapshot rolls the acknowledgement back and leaves the prior
  identity/error on disk after restart; a successful retry does not reactivate.
- A post-replacement fault refuses further registration/acknowledgement success
  until reopen — a fail-stop test, not emulated physical power loss.
- Legacy version-only heartbeats clear unknown ID/digest instead of fabricating
  a combination. Signed immutable pairs remain loadable after interrupted
  staging; fleet `.yaml`/`.yml` publication paths are rejected before mutation.
- Activation drains cache hits, evaluation, process action, outcome creation and
  pipeline submission before publication/retirement; a blocked action cannot
  cross a successful activation. Asynchronous sinks are not awaited.

### Validation

Toolchain `go1.27.4-X:nodwarf5 linux/amd64`, `GOMAXPROCS=2`, `-p 2`. Full tests,
full race tests (aggregate statement coverage **74.9%**) and `go vet` passed;
changed Go files passed gofmt and `git diff --check`. `errcheck` and
`staticcheck` reported only pre-existing findings in unchanged files. The
configured golangci-lint v1.64.8 could not decode this toolchain's export format
(version 5 vs analyzer maximum 2), so the complete CI lint binary was **not**
validated locally. An earlier concurrent run hit existing 50 ms evaluator
deadlines; the serialized runs passed and no deadlines were weakened. Privileged
BPF/VM, real cluster, Rust artifact-required gates, Windows and macOS execution
were not performed.

### API migration and remaining limits

- `ClientConfig.OnUpdate` now returns `error`; embedded callers must wait for
  actual activation and durable publication. `ActivatePolicy(path, commit)` is
  the daemon's activation boundary.
- Ephemeral `NewStore`/uninjected `NewServer` remain supported; production CLI
  startup requires TLS, authentication and `--state-file` unless `--insecure`.
  Historical snapshots without the new identity fields restore with unknown
  ID/digest.
- Full identity is authenticated **self-report**, not attested activation. The
  in-place kernel map was not generation-atomic: default-deny misses could allow
  during rebuild, rollback could not restore dynamic entries transactionally and
  queued kernel events lacked generation tags.
- Immutable revision directories had no bounded GC; symlink/directory-fsync and
  an exclusively owned writable fleet path were required. Fleet snapshots are
  single-writer, local and rewritten on every mutation; post-replacement sync
  failure remains indeterminate across power loss.

### Independent review blockers (follow-up at `b80dfef`)

Two disk-publication blockers were found despite a clear runtime-generation
review. Legacy migration now resolves the module once, reads its actual sibling
signature and verifies the copied immutable recovery pair with the configured
key before changing public aliases. Every staging attempt repeats the
public-alias parent-directory fsync, even when both aliases already have the
expected targets; failed barriers cannot be bypassed by retrying. Deterministic
tests cover absent/unrelated signatures, interrupted staging, publication and
verification failure, and two successive injected parent-fsync failures followed
by recovery. Full tests, full race, repeated focused security tests under race,
daemon vet and staticcheck passed in the follow-up. These are filesystem
call-boundary tests, not physical power-loss validation.

### Native CI corrections

- **Windows** run `43607531593`, job `132485312235`, failed on directory fsync
  (`Access is denied`) and a POSIX mode-bit assertion; it did not establish a
  Windows atomic publication backend. The correction makes Windows `--server`
  fail explicitly before fallback seeding, monitor setup or client registration,
  and direct publication/staging fail before any mutation. POSIX durable-publication
  tests are build-constrained to that backend; Windows runs explicit rejection
  tests instead. The snapshot test uses a private inheritable DACL fixture on
  Windows. Windows test binaries cross-compile and Windows publication rejection
  tests pass under race via a Linux source overlay — **not native Windows
  execution**; a native rerun was still required.
- **macOS** run `43609771669`, job `132492027223`, failed only
  `TestPolicyRevisionConcurrentPairConsistency` with `readlink ... invalid
  argument` during rapid symlink replacement. The verified reader now retries
  path resolution on Darwin at most four times, only for a readlink `EINVAL`
  whose entry is still a symlink per `Lstat`; bytes are read only after a
  successful resolution. Other errors fail closed and signature verification is
  never retried or bypassed. Ten repeated race runs passed; a native macOS rerun
  was still required.

---

## 4. Signed assignment integration onto main

Starts at main `9297209` (PR #38 durable activation, PR #45 supervised host/FD
bootstrap, PR #42 release gates) and applies only reviewed assignment commits
`17b7adf`, `f54480a` and `3d3e78d`. Generation-atomic activation and shared
metadata were **not** imported. See [SIGNED_POLICY_ASSIGNMENTS.md](../SIGNED_POLICY_ASSIGNMENTS.md).

### Conflicts and decisions

- Conflicts were limited to compiler version/identity, runtime load admission
  and pool initialization/replacement. Main's preflight complexity limits before
  build-section parsing remain; debug-info decoding stays disabled; bounded
  initialization, actual allocation validation, strict ABI/action/UTF-8
  semantics, pool deadline/closed checks, anonymous instances and captured
  module replacement remain.
- Pool build claims/digest are captured alongside the same compiled module, not
  looked up from a runtime that might later load another module; a regression
  test reloads the runtime then replaces an old pool member and verifies its
  original identity.
- The default-deny fixture allocates declaration tables separately from its
  persistent event buffer, satisfying main's strict nonaliasing allocator
  contract. Compiler cache identity advances from 6 to 7 because signed build
  sections change final WASM bytes.
- `assignment.json` remains signed mode's **sole** durable publication/startup
  authority; no independent PR38 `current` pointer is chained. Signed daemon
  SIGHUP is refused before any reload callback and generic enforcer activation
  is disabled. Later generation combination must also retain the owner's
  `359c75c` out-of-band-reload prohibition.

### Validation and PR40 refresh

With Go 1.26.11 and `-p 2`: full tests, race tests, vet, configured golangci-lint,
changed-file gofmt/diff and repeated signed-focused race tests (count 3) passed;
real-Cargo input/unknown-posture/temporal and all initialization-deadline
entry-point checks ran and passed. Every `cmd/...` command built natively and
cross-compiled for Darwin arm64 and Windows amd64 with CGO disabled; this is not
native execution or a live BPF test. Standalone staticcheck passed for affected
packages; its full-tree run reported 16 findings in unchanged main files.

The subsequent refresh from signed checkpoint `8634b22` imported main `09fdce9`
(PR40 `061685e`) with three conflicts:

- `cmd/warmor-daemon/main.go`: one `enforcerOpts` shared by ordinary, signed
  bootstrap/recovery and restored-state startup, adding PR40's cgroup
  root/reconciliation interval and metrics-bind fields. Signed config validation,
  trust/time checks, sole-agentstore commit and SIGHUP refusal remain.
- `internal/enforcer/enforcer.go`: retain signed candidate validation and test
  injection while forwarding dynamic cgroup settings to the real platform; keep
  PR40's active-loop flag, capture readiness and metrics readiness callback.
- `internal/compiler/build.go`: retain cancellable toolchain checks/Cargo
  subprocesses, wait bounds, context propagation and failed-crate cleanup, then
  append signed build claims before success. Compiler identity stays 7.

Controller selector-Pending behavior, last-known-good publication, dynamic
cgroup discovery, chart probes and deploy preflight were imported unchanged. No
kernel-generation or policy-host routing combination was enabled. Full tests,
race, vet, configured lint, module verification, native builds and cross-compiles
passed for this merge as well.

---

## 5. Node receipts reconciliation onto `971471e`

- Frozen reviewed PR #57 head: `40de5eb82b3244d69f515fb7a48f14d011851c74`.
- Main merged here: `971471e2ff0b257fd58a695651aa7d67b451a3f0` (telemetry #47,
  deterministic fixtures #56, status #55, compiler compatibility #54).
- Branch/worktree: `fix/node-receipts-main971` / `.worktrees/node-receipts-main971`.
  The original reviewed branch remains frozen. Old-head green checks do not
  establish new-head CI success or production readiness.

Only `internal/enforcer/enforcer.go` conflicted, at the successful evaluator swap:
receipt capture of committed activation and main's replacement/sealing of
optional acknowledged-decision telemetry were both retained under
`activationMu`, event drain, `decisionMu` and `evaluatorMu`, after kernel prepare
and durable commit succeeded. Receipt capture reads `Pool.Identity`, never the
supplied telemetry snapshot. No assignment-checker conflict occurred.

Invariants: receipt daemon mode allocates **no** telemetry collector or fleet
lease; `--receipt-controller` plus `--server`/`--signed-assignments` fails before
trust files, TLS or capture. An owned fake-HTTPS activation test runs with and
without an embedded collector; the collector path supplies a deliberately
different telemetry hash and still requires the committed pool's real signed
digest/ABI/build claims. It covers signature failure, drift withdrawal, failed
kernel rollback, failed durable commit, fresh recovery, telemetry sealing on
generic reload and publication ABA. Failed candidates advance neither the
collector revision nor the evaluator identity. Node receipt code, controller
publication epochs, RBAC/Helm trust gates and compiler-7 artifact claims are
unchanged.

Review the delta with `git diff 40de5eb -- internal/enforcer/enforcer.go
internal/enforcer/signed_assignment.go internal/enforcer/receipt_test.go` and
compare inherited telemetry to pinned main; the full feature is
`git diff 971471e`. The earlier
`node-receipts-integration-review.md` (now [section 13](#13-node-receipt-integration-review-delta))
records the original `40de5eb` reconciliation onto `ce1d5ab`; its pins and
validation are historical, not evidence for this later merge.

Validation used `GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2`: full tests, race tests,
golangci-lint, `helm lint` and ten repeated race runs of receipt activation
(both collector modes), telemetry failure/sealing and signed-mode refusal all
passed, as did `git diff --check` and byte-preservation comparisons. These are
local results, not fresh remote CI, a live-cluster gate, attestation or release
clearance.

---

## 6. Supervised host clean handoff after Git fixture isolation

Status at the time: **experimental, off by default; actual legacy and atomic
Host VM CI still mandatory**. Older in-process/kernel VM successes were not Host
proof.

- Worktree `.worktrees/supervised-host-final`, branch `feat/supervised-host-final`,
  starts at reviewed `d942187`. Accidental empty fixture commits `713981c` and
  `48295bb` are **not ancestors** and remain preserved on the old line. Reviewed
  PR53 checkpoint `5ed1817` is an ancestor, allowing an ordinary fast-forward.
- Merge `8469c53` has exactly parents `d942187` and pinned main `971471e`.
  Conflicts: `internal/enforcer/enforcer.go` (reproduce only the semantic
  resolution from old merge `5664f02`, retaining Host backend, legacy telemetry
  publication and unsupported overlapping-generation guards) and
  `internal/workload/manifest/cargo_test.go` (keep main's nil-safe canonical
  build-claim checks and ABI/pool coverage).
- `7f8b35c` makes generation+telemetry startup options reject early rather than
  silently removing the collector; signed mode retains main's seal/disable
  behavior. `686eb8a`/`cdb10ac` were test-only adaptations; no production
  timeout or assertion was relaxed.
- Hermetic fixture isolation `e33e198` changes only `tests/release/test_release.py`
  (strip inherited `GIT_*`, owned Git directories, private file remotes, hostile
  sentinel test), `tests/integration/run-outcomes.sh` (scope `GIT_DIR`/
  `GIT_WORK_TREE` to individual Go commands) and
  `tests/integration/policy_host_workflow_test.go` (forbid global overrides).
  Python packaging tests run only in an external copied tree with sanitized
  subprocess environment and `PYTHONDONTWRITEBYTECODE=1`.

Retained Host contracts: full artifact-signed legacy/atomic workflow matrix with
strict no-skip/exact-PASS oracles; held-load proof with attributed uncached allow
and fresh confirmation before worker release; independent compile/init deadlines
and reaping; test-only phase controls excluded from normal/release/Docker builds;
initialized blocking and effective operator request, relative policy `Abs`,
strict no-follow checks; canonical source trust pins and zero parent WASM
decode/compile; signed daemon + Host/generations refusal; terminal-child cached
allow refusal, old-generation leases, reader close before join, maps/hooks until
Close; 288-byte exact keys and 127-byte policy paths.

Validation at settled checkpoint `cdb10ac` (Go 1.26.11, `GOMAXPROCS=2`, `-p 2`,
Cargo required) ran one sequential pipeline: full normal and race suites, vet,
normal and phase lint, tagged real-worker phase race tests, integration
compile-only, external Python packaging (**26 tests**, **171** identical Git
metadata hashes before/after), shell syntax/actionlint, legacy+atomic Host
**build-only** preparation, phase-marker exclusion in normal binaries, and
Windows amd64/Darwin arm64 test-binary cross-compiles. All passed. These results
do **not** satisfy the mandatory actual legacy+atomic Host VM matrix; no local
VM, host attachment, Docker publication, release/tag or push occurred. The old
branch with the preserved incident evidence must not be used as the clean
publication source.

---

## 7. Supervised host packaging/outcome checkpoint

Base: PR #53 `feat/supervised-host-activation` at `5010198` (includes main
conformance `be15f27`); branch `test/supervised-host-outcomes` in
`.worktrees/supervised-host-vm`.

Implemented: Linux archive helper/public digest metadata with Docker copying the
helper from the same build stage to a root-owned libexec path; explicit bounded
`--policy-host-load-timeout` (5 s default, positive through 10 s) for real
compiler/initialization failure tests; an optional signed whole-daemon host
fixture and separate legacy/atomic CI matrix; exact prepared binary hashes with
matching revision/toolchain/architecture and installed host pin; strict nested
PASS counts; old-host lease/maps-until-Close checks via deterministic real-host
tests. Helm wiring was deliberately deferred.

Local validation (Go 1.26.2, Linux amd64) passed 24 offline Python packaging
tests, `bash -n`, actionlint, focused normal and race tests, tagged integration
compile and offline workflow/VM-guard tests, tagged lint and legacy/atomic Host
**build-only** preparation, and Windows/Darwin test-binary cross-compilation.

The broad normal suite **failed** two existing in-process NetFilter
policy-evaluation tests; broad race execution also failed existing in-process
evaluation deadlines and host CPU/load-phase deadline tests under substantial
concurrent load, with no race-detector warning. The failures passed a smaller
serial race recheck but the broad runs remain **failed**, not retrospectively
green; no deadline, assertion, #41/#51 gate or BPF source/object was relaxed.
Go 1.26 VCS discovery initially stamped the outer checkout revision because it
ignored the worktree `.git` file; the runner now binds `GIT_DIR`/`GIT_WORK_TREE`
to its own checkout and the same-revision assertion passes.

No VM or enforcing daemon was run locally. CI must execute both real signed host
map modes, retain successful non-skipped outcomes and review failures before any
acceptance or default-backend claim. No Docker build/runtime, native arm64 host
bootstrap, seccomp/container matrix, atomic upgrade, native Windows/macOS
execution, native-compromise sandbox, sustained loss or power-loss continuity
evidence was supplied.

---

## 8. Held-load concurrency proof (follow-up to `399f605`)

This follow-up fixes the P2 oracle gap of frozen checkpoint `399f605`: the old
fixture allowed 20 seconds to observe an uncached ALLOW while candidate loading
timed out in 500 ms, so a dispatcher blocked for the whole load could pass after
rejection. PID visibility and an eventual ALLOW were not concurrency evidence.

The proof uses an explicit test profile, not a production bypass: only
`run-outcomes.sh --policy-host` builds daemon and helper with
`-tags policyhost_phaseproof`. Normal, release and Docker builds omit it;
tagged/untagged pairs fail protocol validation rather than falling back. No
production deadline, signature check, resource limit, action, cache rule, kernel
map or enforcement oracle changes.

The tagged real worker acknowledges the signed module upload, sends a
`test-load-held` receipt over its owned pipe and waits for release **before
compilation**. The tagged supervisor forwards a receipt bound to its child PID,
exact module digest and limits over a guest-local Unix socket. Only the selected
compile-heavy/init-loop digest is held; other loads are released immediately.
The fixture completes its uid-65534 helper, observes its PID/path-attributed,
uncached file ALLOW, and only then requests a fresh held-load confirmation; the
worker is released after that confirmation. Rejection, exit, EOF, wrong receipt
or missing ALLOW fails. A blocked dispatcher cannot pass later: once rejected,
the load's socket is closed and cannot supply a fresh receipt.

Negative probes: a shared offline oracle forces `eventMu`-until-rejection
ordering; an enforcer probe holds the **real eventMu**, rejects a real
artifact-signed init-loop candidate, then unlocks and observes a real uncached
last-known-good ALLOW — the oracle must reject it by EOF, not a wall timeout;
tagged real-worker tests check release, cancellation, total deadline, mismatched
release rejection, capacity release and owned-child reaping; normal-build tests
check the profile is inert. "Artifact-signed" means detached module signatures,
**not** signed deployment. The VM workflow was pinned to Go 1.26.11 (the
`399f605` checkpoint used 1.26.2). Focused probes passed, but no actual VM
result, broad-green claim or native OS execution is claimed. The original
`399f605`/`aaf328e` checkpoints remain frozen; see
`supervised-host-outcomes-integration.md` (now [section 11](#11-pr53-supervised-host-outcome-gate-integration))
for the later combined validation.

---

## 9. Supervised evaluator integration with main PR40

*Moved unchanged from `docs/design/supervised-evaluator-main.md` (headings demoted one level). Frozen audit evidence, pinned to the commits named in the text.*

Status: **experimental, off by default, not production sandbox readiness**.

Worktree `.worktrees/supervised-evaluator-main`, branch
`feat/supervised-evaluator-main`, starts at reviewed source `cee01e7` and merges
the pinned main commit `09fdce9`. Merge commit `02c8258` has exactly those two
parents. The source branch/worktree remains unchanged at `cee01e7`; this is not a
merge into main or remote publication. See `supervised-evaluator-integration.md`
for the underlying evaluator and signed/atomic combination gates.

### Actual textual conflicts

There were **eight** conflicted paths:

- `internal/enforcer/enforcer.go`: conflicting imports around main's metrics bind
  address support. Retain `net`/`strconv`, new cgroup/runtime options, metrics
  readiness wiring, and the supervised backend lifetime owner.
- `internal/platform/linux.go`: combine main's exact cgroup scope and injectable
  monitor readers with the generation capture/single-reader drain state. Preserve
  readiness notification on real reader failures; normal wrapped `ErrFlushed`
  remains a queue barrier, not a capture failure. Main's shutdown reader
  interruption closes readers without detaching protection, while activation
  still uses `FlushLSMEvents` and the existing single-reader fence.
- `internal/policyhost/{host.go,protocol/protocol.go,protocol/protocol_test.go,`
  `worker/worker.go}`: add/add from main's older PR45 implementation versus the
  reviewed protocol-v2 metadata backend. Keep the reviewed source versions,
  including digest trust, bounded canonical metadata readiness and terminal host
  health; no downgrade to v1.
- `docs/design/{supervised-policy-host,wasm-compilation-isolation}.md`: keep the
  explicit experimental integration status and limitations, not main's stale
  statement that no enforcer adapter exists.

`internal/compiler/build.go`, `internal/ebpf/policy_map.go`, and daemon flag
wiring **did not conflict textually**. The compiler Context/cancellation and
failed-crate cleanup code is identical to main. The policy-map change relative
to reviewed source is only main's safe cgroup filter replacement; the existing
**288-byte exact keys** and **127-byte policy-path contract** remain unchanged.
There is no BPF C/embedded-object or dependency-file delta from `cee01e7`.

### Semantic integration fixes and combined regressions

Main's `Enforcer.Ready` initially required a nonnil `*wasm.Pool`, incorrectly
rejecting every valid supervised host. It now accepts a live host without a
parent runtime/pool, rejects a terminal host, and still requires an active event
loop, uncanceled context and healthy optional platform readiness source. Legacy
in-process readiness retains its pool check. Protocol-v2 child readiness and
HTTP/runtime readiness are separate APIs: neither is remote exact-digest node
attestation or proof of durable assignment acknowledgment.

One newly imported failed-reload test directly called `e.evaluator.SetTimeout`;
the evaluator is now an interface. It uses the existing checked test-only
in-process accessor, preserving its bounded setup deadline and assertions.

All four Linux monitor paths preserve raw kernel timestamp and scope filtering
**before** acquiring a generation lease. Combined tests check outside-scope
events never acquire leases; LSM IDs survive capture while tracepoints capture
current at dispatch; and delivered leases complete exactly once. A dedicated
scope-churn/drain test verifies:

- rejected reconciliation keeps the previous accepted userspace scope and
  withdraws platform readiness;
- successful reconciliation restores readiness without relabeling/releasing
  already queued old-generation work;
- empty scope filters subsequent samples but cannot swallow a dispatch fence;
- a normal wrapped flush does not withdraw readiness;
- a real reader failure both withdraws readiness and wakes/fails generation
  drain, without starting another flush.

The existing old-host lease drain, compile-heavy child kill with concurrent
generation work, terminal noncached failures, immutable retry/uncertain commit,
fleet sole-owner local-reload rejection, and signed+atomic rejection tests remain
enabled. Main's cgroup discovery/root/reconciliation options reach platform and
container resolution; metrics bind configuration and HTTP readiness are retained.

### Limits retained, not solved

Dynamic cgroup filter replacement is not atomic across the tracepoint/LSM maps
and the accepted userspace scope. Discovery lag, partial-map errors, obsolete
kernel IDs until retry and lack of selector routing remain main's documented
limitations. A sample already admitted to the userspace queue keeps its captured
scope/generation lifetime even if later discovery removes that cgroup. This is
not a new atomic policy-and-scope transaction, instantaneous pod coverage, or
crash-continuous protection.

Compiler Context support is preserved for callers that pass one (including the
controller). Existing callers that omit it, such as legacy daemon YAML builds,
remain unbounded by that option; this integration does not silently claim a new
compiler-process boundary. Supervised mode still requires compiled signed WASM
and never routes module decoding/compilation through the parent.

The separately owned signed-mode daemon/PR49 integration is not imported by the
main pin `09fdce9`. Signed-assignment + atomic-generation startup/activation
remains explicitly rejected, including host mode. Release packaging for the host,
whole-daemon supported-kernel VM evidence and the stronger native-compromise/RSS
sandbox architecture remain open. No host-wide hooks, cluster or live enforcing
daemon are used in this integration's validation.

### Security review follow-up from source `cee01e7`

The source reviewer identified two blockers; fixes live only on this main merge
branch, leaving the review pin unchanged:

1. **Loaded hooks were mistaken for blocking posture.** `Capabilities.LSMEnforcement`
   means loaded hooks, not that `--lsm-enforce` was enabled. Required signed
   default-deny now requires both the normalized operator request and the optional
   platform `LSMBlocking()` status. Linux publishes that status only after scope
   installation and a successful enforce-toggle write. Initialization failures
   fail Load, never report blocking, and fail readiness when blocking was
   requested. A real-child/fake-platform regression reproduces the loaded,
   `RequireLSM=true`, `LSMEnforce=false` bypass with trusted complete metadata and
   rejects it before any default-deny map preparation. Tests also cover missing
   initialized status, failed toggle initialization, and successful blocking.
2. **Relative policy paths failed strict staging.** `EvalSymlinks` can return a
   relative path while `StageFile` intentionally requires a clean absolute path.
   Supervised preparation now calls `filepath.Abs` before resolving revisions,
   including candidate signature path resolution. Real-child tests cover relative
   regular paths, relative parent revision aliases and reload. Strict no-follow
   staging still rejects parent aliases introduced after resolution and symlinked
   detached signatures; the fix does not weaken the staging boundary.

Focused re-review target: reviewer session `ses_e252e37beffephzaWPKFIMdC7h`.
Fix commit `ac64c64`; follow-up `6b53f74` adds relative generation-path coverage
and removes the misleading loaded-hooks "kernel enforcement active" log. These
are ready for focused re-review; this document does not claim reviewer approval.

### Validation record

Code checkpoint `6b53f74`, Linux unprivileged, **Go 1.26.11**,
`GOMAXPROCS=2`, package parallelism **`-p 2`**:

- `WARMOR_REQUIRE_CARGO=1 go test -count=1 -p 2 ./...`: pass after both security
  fixes and the relative generation-path follow-up. This is a fresh, uncached
  test execution; actual compiler-generated policy tests are required, not skipped.
- `WARMOR_REQUIRE_CARGO=1 go test -race -count=1 -p 2 ./...`: pass on the same
  settled code checkpoint, including the real child compiler-deadline tests.
- `go vet -p 2 ./...`: pass.
- `golangci-lint v1.64.8 run --concurrency 2 --timeout 5m ./...`: pass with the
  repository configuration and Go 1.26.11 selected. The lint binary itself was
  built using Go 1.27.2, as reported by its version command.
- Focused scope/readiness/security regressions under `-race -count=5`: pass in
  enforcer/platform. The pattern includes `TestSupervisedRequiredDefaultDeny`,
  `TestSupervisedRelativePolicy`, `TestSupervisedReadiness`, `TestLSMBlocking`,
  `TestGenerationScopedQueue`, and `TestLinuxMonitorsPreserve`.
- Windows amd64 enforcer and Darwin arm64 daemon test binaries cross-compiled
  at this checkpoint: pass. No native non-Linux execution is claimed.
- Integration-tagged `internal/ebpf` and `tests/integration` packages built with
  `-run '^$'`: pass; no integration test or host-hook execution is implied.
- `git diff --check`: pass. No BPF C/object or dependency-file delta from
  `cee01e7`; PR41's 127-byte contract and 288-byte exact keys are retained.

Initial overlapping focused runs caught the imported concrete-evaluator test
call described above. One early CPU-rlimit host test lost its wall-budget race
under concurrent compilation (deadline instead of CPU-kill classification);
the fresh full run passed without relaxing that assertion or its limits. Those
early failed runs are not counted as validation. An initial optional integration
build used nonexistent `tests/outcomes`; the corrected existing package is
`tests/integration` and builds successfully.

Logs use `/tmp/opencode/supervised-main-{full,race,vet,lint,review-fixes,`
`review-repeated,cross-windows,cross-darwin,integration-build}.log`.
No original source/main changes, pushes, PR actions, live cluster deployment,
whole-daemon VM run or host-wide enforcing run was performed.

---

## 10. Supervised evaluator shutdown integration

*Moved unchanged from `docs/design/supervised-evaluator-shutdown.md` (headings demoted one level). Frozen audit evidence, pinned to the commits named in the text.*

Status: **experimental/off by default; no production sandbox or VM readiness claim**.

Persistent worktree `.worktrees/supervised-evaluator-shutdown`, branch
`feat/supervised-evaluator-shutdown`, begins at review pin `9d7183f` and merges
`5aa4556` (including reviewed idle-reader fix `9c3d201` and PR41 transport fix
`0e3a2e3`). Merge checkpoint `7c2bcbc` has those two parents. The reviewed
`feat/supervised-evaluator-main` branch remains unchanged at `9d7183f`.
Security re-review fixes arriving later must be separately scoped commits; this
integration does not claim that review is complete.

### Actual conflict and retained behavior

Only `internal/platform/linux.go` conflicted. The resolution combines
`tracepointMonitor`/error-returning `StopReaders` with existing generation capture,
single-reader flush/fence state, exact cgroup scope and initialized `LSMBlocking`
status. The existing LSM reader seam gains `StopReaders`; production uses the
same `LSMLoader`, not a second reader. Stop closes tracepoint and LSM readers
**before** monitor join, but only resource `Close` detaches maps/hooks. Errors
from reader interruption remain available on repeated platform Stop.

`5aa4556` also imports VM harness closed-stdin protection, the strict real-ring
idle-reader fixture/oracle, and compiler version 7. The compiler-version change
is imported as-is, not a new metadata contract. Existing 127-byte process-path,
288-byte exact-key, protocol-v2 host metadata and signed/atomic combination gates
remain unchanged. No BPF C/object or dependency-file changes are introduced.

### Additional shutdown ordering fixes

- `Enforcer.Close` now cancels and interrupts readers before taking
  `activationMu`. Previously an activation could own that mutex while waiting for
  its own context/drain, delaying shutdown until the grace timeout. One
  `stopProcessing` owner also serializes concurrent Stop/Close and queued-lease
  cleanup, avoiding races on platform teardown.
- Stop does not retire healthy idle evaluators or detach maps. Close waits for
  event processing and the event lifetime barrier, then closes/reaps every
  retained backend before platform resource Close. A guest in an active IPC
  request can be killed/reaped by context cancellation; this does not bypass a
  still-active post-evaluation action/outcome lease.
- Canceled/stopped generation drains do not start another flush or acknowledge
  a ready queue fence as success after known cancellation. Cancellation is also
  rechecked before kernel drain acknowledgment/old-backend retirement. A live
  commit interrupted during shutdown remains `ErrActivationPending`, not an old
  or new successful durable acknowledgment.
- New activations after cancellation are refused. The existing single-reader
  normal flush behavior, original pending flush ownership, old-event routing,
  and host fail-closed/noncached-error behavior are retained.

### Unprivileged test evidence

Tests build the real `cmd/warmor-policy-host` and use fake platform/kernel
boundaries. No BPF/security hooks, live daemon, arbitrary process action or host
enforcement is installed. Action-delay tests replace termination with an inert
test callback; no process is signaled.

- Normal Stop in both legacy and generation mode interrupts a context-ignoring
  fake idle reader, joins it once, and leaves the host/maps usable until Close.
- Close while activation waits for a canceled reader drain does not wait on
  activationMu before cancellation; retained old/current hosts are reaped before
  fake map teardown and no old drain is acknowledged.
- Concurrent Stop/Close during an old-generation post-evaluation action keeps
  both real hosts and fake maps alive until the action completes. An additional
  queued old-generation lease is completed during shutdown; no state retains
  outstanding references afterward.
- An actual endless WASM request is canceled through the real host backend;
  the owned child is reaped before map teardown and its error is not cached.
- Platform tests cover blocked idle LSM reads and blocked channel delivery
  during a concurrent outstanding generation flush, lease release on canceled
  delivery, no fresh flush after Stop, and no flush for an already canceled call.
- Imported PR41 tests separately cover tracepoint reader close-before-join and
  preserved errors. Its real-ring VM fixture is included, not executed locally.

### Remaining gates and limits

The eventual whole-daemon Host VM shutdown gate must include this merged reader
fix and assert clean SIGTERM completion; cleanup SIGKILL is not a successful
shutdown or workload outcome. No VM run is claimed here. Hooks/maps remain alive
until Close but do not survive daemon death. Durable filesystem callbacks are
administrator-owned synchronous functions with no cancellation interface; a
callback that itself never returns remains outside this shutdown bound. Likewise
an intentionally blocked outcome must complete before lifetime retirement;
there is no forced lease timeout that silently closes evaluators under work.

Initial local tests caught two fixture issues: minimal Close needs a nil-cancel
guard, and PID zero deliberately refuses actions before reaching a fake delayed
termination callback. The production guard was retained and the fixture uses an
inert injected callback with a nonzero synthetic PID. Neither failure was hidden
by skipping tests or relaxing shutdown/resource assertions.

### Local validation checkpoint

Code checkpoint `c9cbb7c`, Linux unprivileged, **Go 1.26.11**, `GOMAXPROCS=2`,
package parallelism **`-p 2`**:

- `WARMOR_REQUIRE_CARGO=1 go test -count=1 -p 2 ./...`: pass on the settled tree,
  including actual compiled-policy tests (Cargo absence would fail, not skip).
- `WARMOR_REQUIRE_CARGO=1 go test -race -count=1 -p 2 ./...`: pass on the same
  checkpoint, including real-host compiler deadlines and shutdown cancellation.
- Focused shutdown/platform tests under `-race -count=5`: pass after the queued
  lease and real guest cancellation assertions were added. The preceding merge
  checkpoint also passed ten focused race repetitions.
- `go vet -p 2 ./...`: pass.
- `golangci-lint v1.64.8 run --concurrency 2 --timeout 5m ./...`: pass with Go
  1.26.11 selected; the lint executable reports it was built using Go 1.27.2.
- Windows amd64 enforcer and Darwin arm64 daemon test binaries cross-compiled:
  pass; no native non-Linux execution is claimed.
- Integration-tagged ebpf/outcome packages built using `-run '^$'`: pass. This
  includes the imported VM reader fixture, not execution of enforcing tests.
- `git diff --check`: pass. No BPF C/embedded object or `go.mod`/`go.sum` delta
  from `9d7183f`. Both review branches remain at their original pins.

Logs: `/tmp/opencode/supervised-shutdown-{full,race,focused,repeated-race,vet,`
`lint,integration-build,cross-windows,cross-darwin}.log`. No pushes, PR actions,
source-branch edits, live VM, cluster, or host-wide enforcement runs were made.

---

## 11. PR53 supervised Host outcome gate integration

*Moved unchanged from `docs/design/supervised-host-outcomes-integration.md` (headings demoted one level). Frozen audit evidence, pinned to the commits named in the text.*

Persistent branch `test/supervised-host-outcomes-integration`, worktree
`.worktrees/supervised-host-outcomes-integration`, starts from PR53 **5ed1817**.
Only the reviewed packaging checkpoint **399f605** and held-load proof
**aaf328e** were cherry-picked (local commits **4ec17f9**, **a5e4711**).
The original commits/branches/worktrees remain frozen. No main merge, push,
release/tag or CI execution is performed here.

### Conflict resolution and inherited safety

- Preserve `checkSignedBackendCombination` before configuration/state/output/
  privilege/monitor/child setup and the existing enforcer/bootstrap guards.
  `--signed-assignments` + Host and/or atomic is still unsupported. Added CLI
  regression includes the full artifact-verification/helper-pin/load-deadline
  options to ensure the new option cannot bypass that refusal.
- **Artifact-signed fixtures are not signed deployment.** Both map modes use
  detached module signatures only, with explicit reviewed declaration digests;
  no assignment intent, agentstore publication or combined recovery is claimed.
- Preserve current main ce1/PR41 private VM recordings: use guest-local physical
  `/tmp/warmor-outcome-fixtures/recordings`, 0700, and real privatefile checks.
  Shared checkout files are evidence exports after daemon Wait, never live sinks.
  The helper remains at root-owned physical `/run/warmor-outcomes`; no symlink
  trust exception or ancestor chmod/chown is introduced.
- Retain canonical `policymeta.Source`/observed metadata, requested **and**
  initialized `platform.LSMBlocking()` posture, no parent runtime in Host mode,
  terminal-host cache refusal and old-host lease/Close ownership. No duplicate
  metadata interface/parser or loaded-hook-as-blocking inference is added.
- Release/archive and Docker helper bytes/pin metadata stay from the same source
  build as the daemon; no phase profile/environment is compiled into them.
  The VM pair explicitly uses `policyhost_phaseproof` and verifies embedded
  revision/toolchain/architecture/tag and the installed helper SHA-256.
- Phase receipts prove an attributed uncached ALLOW completes while the signed
  candidate is held **before compilation**, not during native SSA execution.
  Real compiler/init deadlines and eventual-LKG probes follow release. The real
  eventMu negative oracle in both map modes still rejects post-rejection ALLOW.
- New Host CI matrix pins **Go 1.26.11**, requires exact one PASS per selected
  verifier and outcome fixture, rejects any selected skip/failure, and retains
  failure evidence. There is no local/host fallback. Existing #41/#51 strict VM
  gates and PR53's Clang 18/21 BTF fix/authenticated LLVM provisioning are unchanged.

### Validation

Validation is one sequential pipeline, **Go 1.26.11**, `GOMAXPROCS=2`, `-p 2`,
Cargo required for compiler fixtures: full normal suite, then full race suite,
then normal/profile lint, tagged compile-only and Host build-only preparation.
Results/logs are recorded after completion; no broad-green result is inferred
from focused tests. Build-only never launches a daemon, VM or BPF program.

The complete pipeline **passed**, with code settled at **9cb5694** (the full
normal phase began before the identical source was committed; all later phases
and both build-only metadata checks use that commit). No production source or
test assertions changed during execution; only explanatory documentation was
updated. Specifically:

- Fresh `WARMOR_REQUIRE_CARGO=1 go test -count=1 -p 2 ./...`: pass.
- Fresh `WARMOR_REQUIRE_CARGO=1 go test -race -count=1 -p 2 ./...`: pass,
  including signed guards, metadata, initialized blocking, manifest compiler-7
  compatibility, real Host shutdown/lease/deadline tests and recording checks.
- Full configured golangci-lint normal build: pass. Profile lint with
  `integration,policyhost_phaseproof` for host/oracle/harness/daemon: pass.
- Tagged real-worker phase tests under race: pass (release/cancel/deadline,
  wrong release rejection, capacity/reap and stale-receipt refusal).
- `go test -tags integration -run '^$' ./internal/ebpf ./tests/integration`:
  pass, compilation only; no BPF or enforcing test executes.
- Offline packaging/workflow tests: **24 Python tests**, actionlint and shell
  syntax all pass. Host/strict-gate mock-log no-skip/exact-PASS tests also pass
  as part of both full Go suites.
- Build-only legacy **and** atomic Host runs pass with exact paired-profile
  binary metadata/helper pins. Retained artifacts:
  `tests/integration/artifacts/run.f4XTxy` (legacy), `run.l2QasY` (atomic).
- Normal Linux daemon/helper builds pass; a byte-string check confirms both
  phase-control environment names and all three held/confirm/release protocol
  markers are absent from each normal binary (not just unused at runtime).

Logs: `/tmp/opencode/supervised-outcomes-integration-{full,race,lint,profile-lint,`
`profile-race,tagged,packaging,actionlint,build-legacy,build-atomic}.log`.
No failed/partial broad run is relabeled as this successful sequential run.

Actual legacy **and** atomic Host VM CI is still required after coordinator review
and PR53 gate append. No local VM/BPF attachment, Docker publication, native
arm64/container/bootstrap/update evidence or supported combined signed-deployment
Host/atomic transaction is supplied by this integration.

---

## 12. Supervised host: signed/manifest main conflict integration

*Moved unchanged from `docs/design/supervised-host-signed-main.md` (headings demoted one level). Frozen audit evidence, pinned to the commits named in the text.*

This refresh starts at PR53 review checkpoint `5010198` on
`feat/supervised-host-activation`, in `.worktrees/supervised-host-integration`.
`git fetch origin` resolved current main to **`98d2b90`**, including PR49 signed
activation and PR46 workload manifests. Merge **`d0e1144`** has exactly those two
parents. No edits are made to the separately owned
`.worktrees/supervised-host-vm` packaging/test worktree or any frozen source branch.

Status remains **experimental/off by default**. This merge does not run or claim
whole-daemon Host VM validation, deployment receipts, signed-generation atomicity,
packaged host readiness or production native-compromise sandboxing.

### Actual conflicts (nine paths)

- `cmd/warmor-daemon/main.go`: retain both signed and supervised validation-mode
  refusals, main's signed bootstrap/recovery/restore/client startup, Host/atomic
  options, and fleet sole-owner SIGHUP rejection. Signed startup still selects
  agentstore only; no PR38 pointer publication is chained into its commit.
- `internal/enforcer/enforcer.go`: combine main's embedded platform injection and
  `SignedAssignment` mode with reviewed backend ownership, effective initialized
  blocking status, cancellation-before-activation-lock shutdown and generation
  activation. Remove the conflicting duplicate in-process load block: Host mode
  must never construct or invoke a parent runtime while loading bytes.
- `internal/enforcer/signed_assignment.go`: checks use canonical
  `policymeta.Source.Metadata().MatchArtifact`, not a second raw-module parser.
  Preserve effective source static/cache methods and initialized blocking checks.
- `internal/policybuild/metadata.go`: keep the canonical strict custom-section
  codec, including UTF-8/control-character validation. No competing metadata type
  or permissive parser is introduced.
- `internal/wasm/{runtime,pool}.go`: retain one runtime digest/build-claims state
  and pool-captured identity. Main's `CheckAssignment` checks actual ABI, including
  absent=0, against captured module/build data; replacements use the captured
  compiled module and reject changed ABI. Canonical observations capture that
  same identity and remain independent of future runtime reloads.
- `internal/compiler/schema.go`: preserve compiler **7**, add main's immutable
  `Identity = "warmor-yaml/7"`. Main's compiler adds canonical build claims before
  signing and preserves context-aware builds/cleanup.
- `docs/{POLICY_SERVER_STATE,SIGNED_POLICY_ASSIGNMENTS}.md`: replace obsolete
  library-only descriptions with main's real standalone signed operation and add
  the explicit combined-backend gate. Do not describe an unimplemented combined
  transaction as supported.

Manifest code initially merged unchanged, revealing main's PR46 compiler-6 pin
incompatibility with PR49 compiler 7. The full manifest suite correctly refused
every candidate. Review of the 6-to-7 compiler delta found only canonical build
claim appending/identity plus cancellation checks; codegen/fields and deny-first
ordering are unchanged. Separate compatibility commit **`809a3ad`** pins explicitly to 7,
still rejects 6/future versions, and verifies actual compiled ABI, build claims,
deny-first, audit/temporal and namespace isolation. It remains a library/protocol
surface, not automatic selector routing or host-wide controller enforcement.

### Supported modes and early rejection

The default in-process mode and existing artifact-signed Host mode are unchanged.
Host standalone/unsigned-fleet and experimental unsigned-intent generations retain
zero parent WASM decode/compile, exact trusted declaration pins, relative policy
`Abs` before resolution, strict signature/file staging, readiness and reader
close-before-join/host-reap ordering. Private recording output checks and removal
of live lease/fence pointers from snapshots remain intact. Process identity is
still bounded to **127 bytes**, with **288-byte exact policy keys**.

Main's `--signed-assignments` is supported only with its standalone in-process
legacy-map activation model. Its manager verifies artifact plus deployment intent,
fresh trust/clock/declaration pins, stages immutable revisions, and uses exactly
one **agentstore** callback/record for startup and publication. Generic reload,
watcher and SIGHUP bypasses remain refused. Existing bootstrap, restart, renewal,
rollback, replay and publication fault tests are retained.

Untested combinations fail before side effects:

- Signed daemon + Host (with or without generations): refused before opening
  state, outputs, monitors or child processes.
- Signed assignment + atomic generations: refused in both daemon configuration
  and enforcer startup/activation, before policy I/O, kernel Prepare or callback.
- Main's `Options.SignedAssignment` and the prior embedded metadata seam
  `Options.ExpectedAssignment` cannot both be supplied. The latter retains its
  reviewed source-validation API but does not enable signed-daemon Host support.

Required signed default-deny needs a real initialized `LSMBlocking()` status,
effective blocking request, `RequireLSM`, a capable map and complete effective
domains. Loaded-but-audit-only hooks still cannot satisfy the claim.

### Integration regressions retained/added

- Real signed daemon/HTTP/store tests exercise sole-agentstore bootstrap,
  activation, restore, renewal, rollback and failures on the common backend seam.
- Public CLI rejects signed+Host/atomic configurations before privilege or
  assignment-state/output setup; bootstrap tests use a nil manager and invalid
  bundle to prove the gate precedes decode/store access.
- Enforcer tests refuse unsupported combinations before injected platform/policy
  I/O and refuse signed activation before generation Prepare/commit.
- Pool assignment checks and canonical source observations remain bound to their
  original digest/ABI/build data after runtime reload and member replacement.
- The Host compiler parity test now checks **compiler-produced** canonical build
  claims against `compiler.Identity`; it no longer appends a duplicate section.
  Build label, signature or assignment digest still does not grant cache trust.
- The imported signed failed-drain test uses the existing checked in-process
  test accessor for its timeout; no evaluator interface method was broadened.

### Separate Clang 18/21 generation fix

PR53 carries the exact generation-map implementation affected by Clang 21's BTF
forward-declaration loss. Reviewed **`f4bafce`** and **`6efd049`** apply without
conflict as separate commits **`b1afd97`** and **`1612018`**. They preserve the
canonical 16-byte generation value, 288-byte key and 416-byte event layout while
using the complete anonymous typedef, importing reviewed regenerated objects and
testing every little/big-endian object without loading BPF.

The Clang **18/21** CI matrix, authenticated LLVM 21 package provisioning, strict
VM oracle and failure artifact requirements are retained. No kernel gate is
removed or silently changed into a skip. This environment has Clang 23, not the
requested 18/21 executables; offline object ABI validation is not claimed as local
18/21 regeneration or live VM evidence. No BPF objects were regenerated ad hoc.

### Validation record

Validation uses **Go 1.26.11**, `GOMAXPROCS=2`, `-p 2`, Cargo required for real
compiled policies. Results and log paths are appended after the settled full/race
checks. Early focused tests overlapped active work elsewhere and saw ordinary
50ms evaluation/initialization deadline failures; no production deadlines were
relaxed and no failed run is counted as passing evidence. Lint initially found
another runner's global lock and was rerun using `--allow-serial-runners`, not
by disabling the lock or changing another worktree.

Settled code checkpoint **`809a3ad`**:

- `WARMOR_REQUIRE_CARGO=1 go test -count=1 -p 2 ./...`: pass, fresh full execution
  after the manifest compatibility correction; no passing claim for the earlier
  compiler-pin failure.
- `WARMOR_REQUIRE_CARGO=1 go test -race -count=1 -p 2 ./...`: pass on the same
  settled code checkpoint, including standalone signed and Host/manifest tests.
- Focused signed relay/bootstrap/gates, pool identity, compiler claims, real Host
  compile deadline and metadata parity tests under `-race -count=3`: pass.
- Complete manifest tests with `WARMOR_REQUIRE_CARGO=1 -race -count=1`: pass after
  the explicit compiler-7 compatibility review; no composition tests are skipped.
- Full `go vet -p 2 ./...` and configured golangci-lint v1.64.8 (concurrency 2,
  serial runner lock, Go 1.26.11 selected): pass. The lint binary reports its own
  build toolchain as Go 1.27.2, not the analyzed repository toolchain.
- Native builds of all commands: pass. Windows amd64 enforcer and Darwin arm64
  daemon test binaries cross-compiled: pass (not native OS execution).
- Integration-tagged ebpf/outcome packages built with `-run '^$'`: pass.
  Offline strict generation/VM harness oracle tests under the race detector:
  pass. No enforcing fixture or VM is run by these commands.
- Both-endian embedded ELF/Go generation ABI checks: pass. Reviewed objects and
  BPF source match `f4bafce` exactly, with no ad-hoc regeneration or weakened gate.
- `git diff --check`: pass. No `go.mod`/`go.sum` delta; the host path, generation
  lifetime, shutdown, cache-trust, private outputs and snapshot lease-clearing
  implementations are retained from the reviewed source checkpoint.

Logs: `/tmp/opencode/supervised-signed-main-{full,race,focused-race,manifest-race,`
`object-abi,gates,vet,lint,build,windows,darwin,integration-build}.log`.
No push, PR/main coordination action, source-branch edit, VM-owner worktree edit,
live cluster, host-wide enforcement or native cross-platform execution occurred.

### Refresh to externally merged PR41 main `ce1d5ab`

Merge **`3fa712a`** has parents `745231f` and **`ce1d5ab`** (PR41 exact checkpoint
`1ea758e`). Four manifest files conflicted: `README.md`, `bundle.go`,
`cargo_test.go`, and `manifest.go`. Resolution retains main's explicit compiler-7
static identity/ABI/deny-first review and compiled path/endpoint boundary tests,
plus this branch's canonical `policybuild` claims assertion and explicit
old/future-version refusal. The two imports required by those separate checks
are both present. The compiler remains 7; exact policy paths/keys stay 127/288.

Main's private guest recording helpers and event-outcome VM fixtures, and its
scheduling-independent cache/statistics tests, are imported. Two new test-only
`e.evaluator.SetTimeout` calls are adapted in **`162587d`** to the existing checked
in-process accessor because this branch uses the common evaluator interface.
Their five-second fixture budgets/assertions are unchanged; production limits
and Host behavior are untouched.

There is **no production code delta** from `745231f` in Host metadata/trust,
signature/absolute-path staging, effective initialized blocking, signed mode
guards/sole-agentstore commit, private-output snapshot clearing, readiness,
generation old-host leases, reader Stop/Close or BPF layouts. The separately
reviewed Clang/BTF fixes remain included without duplication. No gate is removed.

External PR41 kernel/VM results reported by its owner are not a local Host
whole-daemon result. Local validation remains unprivileged tests and offline
gate/oracle checks; the separate Host VM packaging owner keeps its own worktree
and review pin. No edits are made there.

Validation is one **sequential** run of fresh full tests, full race tests, vet
and lint, with Go **1.26.11**, `GOMAXPROCS=2`, package parallelism **`-p 2`** and
Cargo required. The two test accessor edits landed before the run built the
enforcer package; the remaining race/vet/lint phases use settled code `162587d`.
No production code changed during validation. Logs use
`/tmp/opencode/supervised-ce1-{full,race,vet,lint}.log`.

- Sequential phase 1, `WARMOR_REQUIRE_CARGO=1 go test -count=1 -p 2 ./...`:
  pass, including the imported compiler-7 static identity and private evidence
  helper tests. No skip/timeout assertion or production limit was relaxed.
- Sequential phase 2, `WARMOR_REQUIRE_CARGO=1 go test -race -count=1 -p 2 ./...`:
  pass, including signed mode, real Host deadlines/shutdown, private recordings
  and manifest tests.
- Sequential phase 3, `go vet -p 2 ./...`: pass.
- Sequential phase 4, configured golangci-lint v1.64.8 with
  `--allow-serial-runners --concurrency 2 --timeout 5m ./...`: pass.
  The complete sequential pipeline exited successfully; no overlapping local
  validation pipeline was started and no kernel/Host VM execution is implied.

---

## 13. Node receipt integration review delta

*Moved unchanged from `docs/design/node-receipts-integration-review.md` (headings demoted one level). Frozen audit evidence, pinned to the commits named in the text.*

### Pinned inputs and scope

* Frozen receipt source: `8b149eee3aad1ad90978bf1c344250fbb7f189ce`.
* Merged main: `ce1d5abd5a5ad8d78829c3001ff5eb8228964a57`.
* Integration branch: `feat/node-receipts-integration`; persistent worktree
  `.worktrees/node-receipts-integration`.

This integrates the default-disabled receipt path with main's signed assignments,
compiler 7 and exact artifact metadata. No fleet/controller combined-mode support,
new token privileges, workload selector application, live-cluster acceptance or
attestation claim is added. The source branch/worktree remains untouched.

### Textual conflicts and resolutions

1. `internal/enforcer/enforcer.go`: retain main's signed-assignment startup checks,
   kernelEnforce posture and shared activation transaction. Keep receipt capture
   only at the committed evaluator swap/startup boundary, invalidating after
   failed kernel rollback. Keep the receipt's loaded-vs-enabled LSM distinction.
2. `internal/wasm/pool.go`: retain main's moduleDigest/buildMetadata capture,
   ABI consistency checks and replacement using the captured compiled module.
   Remove the receipt branch's duplicate ABI field/getter.
3. `internal/wasm/runtime.go`: main's metadata parsing and digest assignment win;
   remove the duplicate receipt-only loadedDigest field/getter. Runtime code is
   unchanged from pinned main after resolution.
4. `internal/wasm/wasmtest/wasmtest.go`: retain main's `VersionedConstPolicy` and
   default-deny fixtures; receipt tests use this existing fixture builder.

### Semantic integration changes requiring independent review

* `wasm.Pool.Identity()` returns value copies of main's captured digest, ABI,
  artifact compiler and default-action claims. Both `CheckAssignment` and
  enforcer receipt capture use this one identity; loading a candidate into the
  runtime cannot change an old pool's identity or replacement declarations.
* Receipt manifests distinguish the controller composition/compiler profile
  (`compiler`) from artifact build declarations (`artifactCompiler`,
  `defaultAction`). Both sides check declarations against the active pool. The
  controller rejects missing, compiler-6 or contradictory-default-action
  declarations before publication. Claims are not semantic/provenance proof.
  This adds required wire fields for receipt eligibility: older receipt clients
  or manifests without artifact build declarations fail closed rather than
  silently asserting compiler-7 compatibility.
* `compiler.PolicyABIVersion` merely exposes the existing codegen decision. It
  does not change generated Rust or add a second ABI export; a regression asserts
  controller prediction and the single generated export agree for ABI 3/5.
  Compiler version/identity, Build metadata emission, generated Rust behavior,
  runtime metadata parsing and pool instantiation remain pinned-main behavior.
* Reject `--receipt-controller` with `--server` or `--signed-assignments` at the
  first statement of `runDaemon`, before privilege checks, trust files, TLS or
  capture. Child-process tests use missing trust paths to assert ordering. Library
  `ActiveReceipt` independently refuses signed-assignment mode. Standalone
  detached artifact verification remains tested with real New/Start/ActivatePolicy
  and HTTPS receipt transport (only platform/Kubernetes backends faked).
* The publication-epoch logic from reviewed source is retained: a random epoch
  commits atomically only with a changed publication, remains stable on no-op
  reconcile/restart, and failed writes never become a durable epoch. ABA and
  exact-generation tests now publish real metadata-bearing tiny WASM fixtures.
* Withdrawal's bound principal/challenge/boot/sequence/freshness checks still
  precede clearing evidence. New compiler/default-action contradictions use that
  same withdrawal behavior; identity authentication itself is unchanged.

### Review boundaries

Review `git diff ce1d5ab` for the complete receipt feature relative to main and
`git diff 8b149ee` for main plus the integration resolutions. In particular,
check unchanged main runtime/pool initialization, signed-intent checks and
compiler-7 metadata generation against the pins above. Helm manifests/RBAC stay
default-disabled and unchanged from reviewed receipt source. No real cluster,
TokenRequest, host capture backend or privilege infrastructure is used by the
integration tests.

### Validation

Run sequentially with `GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2`:

* `go test -p=2 -count=1 ./...` — passed (including Helm contracts).
* `go test -p=2 -race -count=1 ./...` — passed, no race reports.
* `golangci-lint run --allow-serial-runners --concurrency=2 --timeout=10m ./...`
  — passed, empty diagnostics.
* `helm lint deploy/helm/warmor` — passed; icon recommendation only.
* `git diff --check` and resolved-conflict checks — passed.

Logs are in `/tmp/opencode/node-receipts-integration-{full,race,lint}-go1.26.11.log`.
The owned-fake HTTPS test covers signed-artifact activation drift/rollback/ABA;
pool tests retain identity across runtime reload and pool replacement. There was
one corrected test-only flag typo (`--assignment-clock` versus main's existing
`--assignment-clock-health`) in an initial targeted run; final full and race
runs above include the corrected early-rejection test. No main trust flag was
renamed. These tests do not establish real-cluster or privileged kernel outcomes.

---

## 14. Supervised evaluator integration checkpoint validation

*Moved unchanged from `docs/design/supervised-evaluator-integration.md` (headings demoted one level). Frozen audit evidence at code checkpoint `480d5d6`.*

Unprivileged integration tests build the actual host command and substitute only
the platform/kernel publication boundary. They exercise captured old-host leases,
post-commit uncertain durability, exact retry ownership, bad signatures and
malformed candidates before Prepare, terminal worker timeout/noncached denial,
effective trusted static/cache methods, and actual child-observed ABI/build
assignment mismatches. A real compiler-heavy valid module must hit the parent's
load deadline while active-generation events continue; immediate next activation
checks killed-child reaping/capacity release. No sleeper/mock worker stands in
for compilation.

Whole-daemon supported-kernel VM evidence, sustained resource
and event-loss tests, native non-Linux execution, restart/power-loss continuity,
and the combined signed/atomic commit model remain open. No host-wide enforcing
run or BPF feature/object change is claimed here. Validation commands/results
are recorded at the final checkpoint, not inferred from this test inventory.

#### Local checkpoint validation

Code checkpoint `480d5d6`, Linux unprivileged, **Go 1.26.11**, `GOMAXPROCS=2`,
package parallelism **`-p 2`**:

- `go test -p 2 ./...`: pass.
- `go test -race -p 2 ./...`: pass.
- `go test -race -p 2 ./internal/enforcer -run 'TestSupervised|TestGeneration'
  -count=5`: pass, including real compiler-deadline and concurrent active work.
- `go vet -p 2 ./...`: pass.
- `golangci-lint v1.64.8 run --concurrency 2 --timeout 5m ./...`: pass. The lint
  executable itself was built with Go 1.27.2; analysis ran with Go 1.26.11 selected.
- `WARMOR_REQUIRE_CARGO=1 go test -p 2 ./internal/policyhost ./internal/wasm
  -run 'TestCompiled|TestReal.*(Compiler|Cargo)|TestGenerated' -count=1`: pass;
  actual compiler-generated metadata/decision parity tests did not skip.
- Windows amd64 enforcer and Darwin arm64 daemon test binaries cross-compiled
  successfully at `c1dc1dd`; no native non-Linux execution is claimed.
- `git diff --check`: pass. No BPF C/embedded object or `go.mod`/`go.sum` delta
  from generation base `22cc85e`. PR41 transport follow-up `0e3a2e` is not included;
  this integration makes no claim to its separate VM evidence.

Base is `22cc85e`. It contained no PR45 implementation; host base `de4065d`, lint
fix `f394546`, metadata `d68d0af`/`48d5c41`/`c7ff006`, FD fix `84a8176`, and signed
assignment/store dependency `d869cb5` were cherry-picked. The single real source
conflict in `internal/wasm/staticrules.go` retained PR41's 127-byte path/UTF-8 and
canonical endpoint validation while adopting canonical metadata types. Custom
duplicate exports now decline optimization under the reviewed metadata contract;
compiler-generated first-match deduplication is unchanged. Fleet sole-owner fix
`359c75c` is included as `db63155`, preserving standalone reload and rejecting
fleet local reload before the enforcer callback.

Logs: `/tmp/opencode/supervised-{full,race,focused-race,vet,lint,cargo,`
`cross-windows,cross-darwin}.log`. Early test failures caught fixture expectations
for the older 254-byte JSON allowance and duplicate-export deduplication; these
were corrected to assert the integrated conservative contract, not skipped.
No original branch/main edits, pushes, PR/merge actions, host-wide enforcing
tests, BPF regeneration or whole-daemon VM execution were performed.

---

## 15. Whole-daemon generation gate validation record

*Moved unchanged from `docs/design/generation-daemon-vm.md` (headings demoted one level). Frozen audit evidence; checkpoints are pinned to the commits named in the text.*

Go 1.26.11, `GOMAXPROCS=2`, `-p 2`: real Cargo build-only preparation passes.
Affected unit/race suites, normal/profile lint and guard/fault/PASS-oracle tests
are run without enforcement. Logs: `/tmp/opencode/generation-daemon-vm-*.log`;
ignored build artifacts: `tests/integration/artifacts/generation-daemon.*`.

At checkpoint `3bf1b26`, the full default `go test -p 2 ./...` suite and affected
package race suites pass. Real Cargo preparation identified that `log` decisions
do not carry the evaluator's audit bit, so the final opposing fixtures use
explicit `deny` plus `mode: audit` for permitted operations. This preserves
nonblocking semantics in both kernel and dynamic writeback and makes the
captured-ID oracle reject wrong-generation enforced/audited decisions. It is
not a relaxation of the required actual EPERM or outcome assertions. A pure
negative-evidence oracle is run on the host and reused for real VM associations.

**Not executed locally:** vimto/QEMU, any privileged/host hook, either supported
kernel's daemon phase, physical crash, signed/Host combination, cross-platform
runtime or BPF regeneration. Publish only after actual non-skipped CI results.
Offline oracles and compilation alone do not establish whole-daemon safety.

#### P2 acknowledgement-oracle follow-up

The `2dc6784` oracle incorrectly armed only after an unknown/error heartbeat.
The follow-up checks **every** receipt: B/version 2 before `retired-2` is always
invalid, including B success before the first error heartbeat. A claimed old A
after live publication is invalid independently of whether it carries an error.
Legitimate pre-live A remains allowed.

Atomic checkpoint records now include an actual guest `CLOCK_MONOTONIC` sample.
The server fixture samples that same clock at HTTP ingress, **before** decoding
the request or reading phase records. Validation uses phase time as of ingress:
retirement observed during decode cannot excuse early B, and publication after
ingress cannot invalidate pre-live A. Final transcript reconciliation handles a
phase record whose atomic rename raced the handler's first read. Neither control
files nor heartbeat fields supply phase timestamps, future timestamps fail, and
the checkpoint and its timestamp are published in one atomic record.

Offline negative transcripts include the exact early-B → first pending error →
retirement → B-success counterexample; old-A/no-error after live; early B decoded
after retirement; late-live-record reconciliation; and the valid pre-live-A →
pending → retirement → B-success sequence. This is an oracle fix, not a pipeline
snapshot/lease fix or evidence that the VM phases have executed.

Follow-up validation: Go 1.26.11, `GOMAXPROCS=2`, `-p 2`; normal affected package
tests, gate race oracles (10 repetitions), profile guard/timestamp/fault race
oracles (10 repetitions), normal/profile lint and profile vet pass. The tagged
integration fixture compiles with `-run '^$'`; no VM/host hook was run. Logs:
`/tmp/opencode/generation-daemon-vm-p2-*.log`.

#### PR51 integration prerequisite: recording ownership

Read-only source review of PR51's `54d9ea5` found a necessary fixture change not
present in this branch's old `6efd049` base: `outcomeFixture.recordings` is created
by `createOutcomeRecordings(f.work)` on the guest filesystem. Daemon recordings
must go there, **not** to `f.dir` in the shared host-user-owned checkout, since
the enforcing daemon is guest root and PR39's private-path checks must stay on.
`exportOutcomeRecording` runs only after daemon wait/forced cleanup completes,
retaining partial evidence without weakening source recording ownership.

The new PR51 integration retains `54d9ea5`: all `FileSink` recordings are made
inside guest-root-owned `work/recordings` (0700), never the host-owned artifact
checkout. Validation before every daemon start requires that exact directory,
no symlink, mode 0700 and the daemon's effective UID. No ownership repair or
chmod bypass is performed. `stopOnce`/explicit stop waits before cleanup exports
the closed recording once, and export failure still fails an already-failed
subtest. Unit oracles reject shared/public recording paths, missing/failed
exports, nonzero wait, SIGKILL cleanup and timeout even if cleanup returns nil.
Generation-specific control directories also live under guest-only
`/var/tmp/warmor-generation-*` mode 0700, with status/evidence files mode 0600;
the fixture copies them to host artifacts after daemon cleanup. Those deliberate
exports are not the live daemon recording directory. The first fixture cherry-pick
had conflicts only in main startup and daemon cleanup. Both startup checks and
private-recording post-wait export were preserved; later picks applied cleanly.
No edit or merge was made to the PR51 owner branch. Actual VM CI on both kernels remains required after
combining the fixtures; local oracle passes do not prove private recording or
whole-daemon execution under that newer main.

#### Final PR51 integration validation

Code checkpoint `ae16720` on `test/generation-daemon-integration`, Go **1.26.11**,
`GOMAXPROCS=2`, `-p 2` where applicable. The complete normal test suite and complete
race suite were run **once each, sequentially**, not concurrently:

- `go test -p 2 ./...`: pass.
- `go test -race -p 2 ./...`: pass.
- Repository-configured golangci-lint, normal full tree: pass.
- Profile-tagged golangci-lint for fixture/seam/daemon packages: pass.
- Root actionlint v1.7.7: pass (`-shellcheck=` because shellcheck is unavailable;
  shell syntax separately checked with `bash -n`).
- Real Cargo `run-generation-daemon.sh --build-only`: pass; normal/profile
  daemon binaries, all exact helper inputs and generated A/B artifacts hashed.
- Profile guard/timestamp/fault race oracles, ten repetitions: pass.
- Normal-build control-flag absence passes with no tags, `integration` alone,
  and `generation_daemon_vm` alone. Both tags remain necessary to include it.
- Profile-tagged vet and compiler-invalid artifact oracle: pass.
- Whitespace checks: pass. No BPF source/embedded object, ABI, `go.mod` or
  `go.sum` changes relative to `e3f5b84`.

The strict daemon matrix retains hard dependencies on the **entire Clang 18/21
compiler matrix** and built IMA kernel job; neither compiler nor 6.1.188/6.18.53
daemon outcomes may continue-on-error. Offline workflow tests enforce these
dependencies. Local logs are `/tmp/opencode/generation-daemon-integration-*.log`;
latest build-only inputs are in ignored `artifacts/generation-daemon.P9BAQk`.
No QEMU/vimto execution, BPF attachment, host enforcement, pushes or original
branch edits occurred. CI must actually execute all required phases without
skips on both kernels before merging; the feature stays experimental.

---

## 16. Compiler artifact publication merge and port notes

*Moved unchanged from `docs/design/compiler-artifact-publication.md` (headings demoted one level). Written before PR #52 merged, so statements that call it unmerged are historical.*

This branch starts at main `c4887c8`, not the process-bounds branch. The intentional
overlap is `internal/compiler/build.go`:

1. Keep PR #52's tool runner, deadline, cancellation, and diagnostic bounds in
   `checkCargoContext` and `cargoBuild`.
   Retain this branch's `cargo rustc ... -- --emit=link=<sanitized basename>`
   arguments with `cmd.Dir = crateDir`, so Cargo does not hard-link the candidate
   into its artifact cache and comma-containing temp parents remain valid.
2. Keep `cargoBuild` returning **only** its private `builtPath`; discard its old
   destination resolution/read/write tail, including any pre-write context
   check there.
3. Keep main's post-Cargo context check, this branch's bounded read and metadata
   append in `Build`, and its one call to `artifactPublisher.publish`.
4. Preserve the pre-commit context check in the publisher. Do not reintroduce
   a post-commit cancellation failure or a second write to the destination.
5. Run the process-bounds and publication tests together, plus the real Cargo
   signed-assignment/ABI test. No metadata should be removed while resolving
   the overlapping old-branch diff.

Targeted validation uses Go 1.26.11 with `-p 2`: compiler/policybuild unit and race
tests, plus the real Cargo
`TestCompiledAssignmentRetainsBuildContextSafeIdentifierAndMetadata` test in
`internal/wasm`. Windows and Darwin build checks are compilation evidence only,
not native filesystem/durability test results. The real-Cargo permissions test
runs in a fresh shell subprocess with umask 077; it never changes the test
runner's process-wide umask. Hard-link regressions check both Cargo output and
destination rejection, preserved alias contents/identity, and staging cleanup.
The comma-TMPDIR regression also uses a fresh child and real Cargo: it checks the
raw output is singly-linked, final bytes equal raw WASM plus metadata, and signed
loading retains the expected ABI/declarations. A real rustc option failure must
preserve the previous signed artifact and leave no staging files or crate.

### Integration port

`fix/compiler-artifact-publication` is frozen at `5cf6db5`. The separate
`fix/compiler-artifact-integration` worktree starts there and merges main
`971471e` (telemetry, current-status documentation, and manifest/compiler-7
compatibility). The merge has no conflicts and leaves the reviewed compiler,
metadata, signed-assignment test, and CI changes unchanged. PR #52's unmerged
process helpers are deliberately not included; the merge guidance above still
applies when they are integrated separately.

Validation is local Linux test evidence, not native Windows/macOS filesystem
durability, host-hook enforcement, sandboxing, or live infrastructure evidence.
Python release checks run only from an external source snapshot, with a fresh
HOME, empty Git templates, disabled hooks, and an allowlisted environment with
no ambient `GIT_*` variables. This main revision contains 22 Python tests; do not
report the unmerged hermetic-fixture branch's larger count as this port's result.

The full normal and race suites pass sequentially with Go 1.26.11, `-p 2`,
`WARMOR_REQUIRE_CARGO=1`, and `WARMOR_TEST_CARGO_BUILD=1`, including real-Cargo
CLI compilation, controller last-known-good restart recovery, signed artifact
roundtrips, and manifest/compiler-7 compatibility. Changed-code golangci-lint
against `971471e`, formatting, and whitespace checks pass; the external-copy
Python run passes all 22 tests. Windows/amd64 and Darwin/arm64 compiler test
binaries cross-compile, which does not establish native durability behavior.
An initial normal-suite attempt hit temporary-filesystem quota while linking;
the successful rerun uses a dedicated disk-backed temp directory, without
deleting shared caches or another session's files.

The validated code merge is `c216cd3` (parents `5cf6db5` and `971471e`). The
follow-up integration commit changes only these validation notes; the source
branch remains frozen. No push or PR creation is part of this local handoff.
