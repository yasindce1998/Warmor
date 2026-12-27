# Node-local workload coordinator (independent integration boundary)

`internal/workload/coordinator` adds concrete source lifecycle to the immutable
resolver in `internal/workload`. It is **not wired into the daemon, controller,
enforcer, or kernel**. No selector behavior or deployment permission changes.
This is not evidence that workload policy isolation works on a real node.

## Wiring API and ownership

1. Supply an explicitly authorized host node name and Kubernetes runtime scheme.
2. Construct `NewHostVerifier(HostConfig{...})` on Linux, with administrator-known
   host proc/cgroup mounts and independently known namespace identities. Set
   `MaxObservationGap` no larger than coordinator `MaxAge` (e.g. 30 seconds).
3. Construct `NewUnixRuntime(DefaultUnixRuntimeConfig(socketPath, socketUID,
   resolver, verifier))`. No socket discovery, TCP fallback or HTTP runtime shim.
   Whole-cgroup bindings are refused by default. Set
   `AssumeExclusiveCgroupOwnership` only under the separate validated runtime
   ownership contract below; live PID ownership alone is insufficient.
4. Construct `NewPodHTTPSource(DefaultPodHTTPConfig(apiRoot, node, httpClient))`.
   Supply a CA-verifying HTTPS client and rotating token provider (or authenticated
   client transport). HTTP redirects are disabled. Transport ownership stays with
   the caller; configure connection/header/TLS timeouts and close idle connections
   when the application stops. The API needs list/watch Pods; the server-side
   `spec.nodeName` field selector limits data, **not RBAC authorization**. A trusted
   API server and appropriately scoped credentials remain required.
5. `New(DefaultConfig(node, runtime), runtimeSource, podSource)`, then `Run(ctx)`
   exactly once. Run owns the runtime and verifier until cancellation. On a
   construction failure before Run, close already-created resources yourself.
6. Obtain `view := coordinator.Current()`, then
   `identity, reason := view.Lookup(cgroupID, eventLifetime)`. Accept only
   `reason == workload.Verified`. `Ready()` means the two sources are fresh,
   **not** that every cgroup is known or any policy has been activated.

Never manufacture an event lifetime from the current binding. A trusted event
producer must associate the observation with its actual incarnation. The opaque
lifetime includes host boot ID, producer-session randomness, and a monotonically
increasing observed incarnation; it is not a token reconstructible from a PID.
This package deliberately does not export a cgroup-ID-only verified lookup.

Custom Pollers and PodSources are trusted adapters: honor cancellation, bounds,
complete-set semantics, and synchronous callback ownership. The coordinator
copies Pods, protobuf inventory and binding slices before retaining them.

## Runtime PID trust is explicit, not provided by CRI

CRI v1 `ListContainers` and `ContainerStatus` **do not standardize a host PID or
process-start identity**. `TrustedVerboseInfoPID` supports one optional installed-
runtime contract: `ContainerStatus(verbose=true).Info["info"]` contains a numeric
`pid`. Its zero value refuses to resolve anything. Setting
`AssumeLivePIDOwnership: true` explicitly assumes that the authorized runtime
returns the live init PID for that exact container throughout observation,
including protection against stale status and PID reuse. Validate this guarantee
for the installed runtime/version before opting in. Merely observing a positive
integer in containerd/CRI-O verbose output does not prove that guarantee.

The adapter checks exact status ID, running state, creation timestamp, container
name and attempt before observation, then rechecks PID ownership after host
verification. These detect ordinary changes but **cannot fix a lying runtime or
an unchanged cached PID that was reused**. When this trust assumption cannot be
established, use a separately audited native runtime/task-lifetime adapter or
leave resolution disabled. No process-name search, PID enumeration, shortened ID,
directory-name parsing, runtime labels or Pod labels can replace this evidence.

### Exclusive cgroup ownership is a separate required runtime contract

`UnixRuntimeConfig.AssumeExclusiveCgroupOwnership` defaults to **false**, separately
from `AssumeLivePIDOwnership`. Only explicitly opt in if the installed runtime
guarantees that the exact cgroup containing the resolved init PID belongs
exclusively to that container: every process in that cgroup must belong to the
same container, including when other runtime containers cannot be resolved.
This guarantee must cover the binding's use, not merely the instant of one read.
CRI v1 does not provide it; runtime configuration/behavior must be independently
validated, or a separately audited runtime ownership-evidence adapter supplied.
If it cannot be established, leave the flag false and whole-cgroup identities
remain unknown. Host `ProcessClaim` callers must supply the same separate
`ExclusiveCgroupOwnership` assertion; its zero value refuses/retires bindings.

A live, correctly owned PID in `cgroup.procs` establishes membership, **not
exclusive container ownership of the cgroup**. Two containers can already share
a cgroup while only one PID resolves; neither a successful membership read nor
absence of two successful conflicting claims detects that case. No stale PID or
lying runtime is needed. Enumerating members and requiring every PID to be a
container init is not a solution: legitimate container children are ordinary
members. The proc checks below corroborate the cgroup location/lifetime only,
and cannot replace this additional runtime trust boundary.

## Host provenance and retirement

The verifier requires real procfs and unified cgroup-v2 superblocks; a matching
full-root cgroup2 mount in the producer's mountinfo; independently configured
host PID/cgroup namespaces; and the producer running in those host PID/cgroup
namespaces. Delegated cgroup subtrees, cgroup v1/hybrid membership, root cgroups,
relative/escaping membership and missing evidence are refused. `os.Root` pins
authorized roots and prevents file/symlink escape. The administrator must still
authorize those mounts; filesystem type is not an attestation of who mounted it.

For each exact runtime PID claim, it reads host `/proc/PID/stat` start ticks,
unified membership and PID/cgroup/mount namespace links; opens and pins that
exact cgroup directory; verifies its filesystem, device and inode; corroborates
the PID in bounded `cgroup.procs` reads relative to that pinned directory before
and after verification; then repeats the process evidence through both the
retained and current proc PID directories. Host PID namespace membership is
required so `cgroup.procs` numbers and runtime PID claims have the same meaning.
Boot and host namespace provenance are checked each pass. Duplicate PID/container
claims and conflicting cgroup claims are refused. Evidence changes, disappearance,
failed complete polls, excessive observation gaps and reconnection retire continuity. The next successful
observation gets a different lifetime. Holding directory descriptors prevents
an observed cgroup inode being recycled while that evidence remains retained.

Only the exact observed cgroup is bound. Unobserved child cgroups remain unknown;
there is no unsafe ancestor inheritance or recursive scan. Runtime-driven child
enumeration/event evidence is a future adapter, not silently claimed here.
The cgroup inode to BPF cgroup-ID relationship still requires validation on the
supported real kernels. Pinning and double reads are bounded observations, not
a kernel lease on future membership; a process can migrate or exit immediately
after verification. Freshness bounds do not substitute for event-time evidence.

## Freshness, reconnect and resource budgets

* CRI socket path is explicit/absolute, must be a non-world-writable socket
  owned by the configured UID, and every dial verifies Unix `SO_PEERCRED` UID.
  gRPC insecure credentials are used only over that authenticated local Unix
  transport. Administrator-owned parent directories/runtime remain trusted.
* Defaults: 3-second connect budget, 5-second RPC deadlines, 16 MiB receive/
  64 KiB send message limits. Every list/status RPC is bounded by the caller's
  overall 10-second poll budget; no unbounded goroutine-per-container fanout.
  gRPC reconnect uses capped randomized exponential backoff. A poll rejects a
  client connection that has dialed more than once, even if `WaitForReady` hid
  the disconnect and the inventory is unchanged. This retires host evidence
  before polling again on a new connection. It does not notify the routing path
  at disconnect time. The coordinator's failed poll/watch sessions use capped
  exponential scheduling (1–15 seconds).
* Pod list uses consistent opaque resourceVersion pagination and checks every
  returned node locally. Watch starts from that version with the identical
  node filter. Bookmarks do not renew the entire cache's age. UID-safe deletion,
  same-name recreation, modified-UID conflicts, terminating Pods, errors/410,
  malformed JSON and stream disconnects are handled conservatively by replacing
  or revoking the complete snapshot and relisting. resourceVersions are never
  parsed as integers or lexically compared.
* Defaults: 2,048 Pods, 8,192 containers/bindings, 4,096 sandboxes, 500 Pods/page,
  16 MiB total list/cache JSON, 1 MiB/event, 32 MiB/watch and 8,192 watch events.
  Watch is bounded to 20 seconds and the whole coordinator sync to MaxAge.
  Thus many small events and many large cached Pods cannot bypass byte bounds.
  Object allocations have Go/JSON/protobuf overhead; these are finite input
  budgets, **not** an exact RSS guarantee. Tune below installation memory limits.
* Host evidence reads have per-file byte bounds; no recursive proc/cgroup walks.
  Pinned cgroup descriptors peak at twice MaxBindings during replacement (plus
  roots and a constant transient overhead). Configure that cap and RLIMIT_NOFILE
  together. Unsupported/permission-denied containers remain unknown.
* Successful polls run every 5 seconds. MaxAge defaults to 30 seconds, measured
  from source-operation start, not completion. Every Pod event shares that
  list/watch session's original freshness deadline. Every failed source operation
  revokes immediately; neither old inventory nor a bookmark renews identity.
  Retained Views check the deadline directly even before expiry notification.
* Every publication has a new epoch. Replacement, deletion, failure, expiry and
  shutdown invalidate retained Views. Notifications are bounded, nonblocking,
  metadata-only and lossy, with a dropped counter; reconcile from Current rather
  than relying on events as a security log. Expiry is also explicitly published.

## Still required before workload enforcement

Daemon wiring, event-time lifetime production, selected-set generation/digest
activation, cache invalidation, evaluator/action leases, exact kernel routing,
unknown-scope policy, host-scope policy, readiness integration and real-node
opposing-policy tests are intentionally not implemented. View epochs help the
activation integration fence work but do not make a userspace lookup and a kernel
action one atomic transaction. A result must still be revalidated/fenced at
activation/action commit. Unknown is never a verified host task or no-match Pod.
Selectors must remain disabled/Pending under the main integration's safety gate.

### Qualify the ownership boundary before wiring routing

Start with one pinned runtime, shim, cgroup driver and kernel combination. A
native task-lifecycle adapter is a candidate for tying an exact runtime ID to
an init task, but its task events still do not establish exclusive cgroup
ownership. Record what creates the leaf cgroup, which processes can attach or
migrate tasks into it, and whether Pods can delegate or share it. Require an
independently verified, bounded ownership contract; if the runtime cannot supply
it, leave that stack unsupported. Exercise ordinary child processes, shared or
delegated cgroups, task replacement, and lifecycle-stream loss or reconnect before
trusting even an audit-only identity producer.

The two-node K3s fixture uses containerd `v2.1.5-k3s1`, `io.containerd.runc.v2`
with runc `1.4.0`, systemd cgroups, and Linux `6.8.0-147-generic`. In that
[containerd revision](https://github.com/k3s-io/containerd/blob/e77c15f30e5162d6abab671b0d74ca2243e2916e/internal/cri/server/container_status.go#L153-L170),
verbose CRI status takes the PID from the container's stored status. The native
[task Get path](https://github.com/k3s-io/containerd/blob/e77c15f30e5162d6abab671b0d74ca2243e2916e/plugins/services/tasks/local.go#L385-L403)
queries task state, but returns a PID and status, not a process-incarnation
handle or exclusive cgroup claim. Match exact task and process identity and
prove cgroup ownership separately before opting in on this stack. Do not
give the daemon access to the full containerd socket to qualify this path;
that endpoint also exposes mutating RPCs.

On this pinned stack, [containerd's CRI create path](https://github.com/k3s-io/containerd/blob/e77c15f30e5162d6abab671b0d74ca2243e2916e/internal/cri/server/container_create.go#L847-L851)
uses the sandbox's configured cgroup parent, when present, to generate an OCI
path for the full container ID. For a systemd slice, its
[path helper](https://github.com/k3s-io/containerd/blob/e77c15f30e5162d6abab671b0d74ca2243e2916e/internal/cri/server/helpers.go#L439-L447)
uses `slice:cri-containerd:ID`. The matching runc `1.4.0` source
[passes the init PID to the cgroup manager before releasing the child](https://github.com/opencontainers/runc/blob/8bd78a9977e604c4d5f67a7415d7b8b8c109cdc4/libcontainer/process_linux.go#L759-L777),
and its [systemd cgroup manager](https://github.com/opencontainers/runc/blob/8bd78a9977e604c4d5f67a7415d7b8b8c109cdc4/vendor/github.com/opencontainers/cgroups/systemd/v2.go#L294-L329)
sets `Delegate=true` for scopes. This explains how normal startup places a
task. It does not establish who can write membership or create and use child
cgroups on the live installation. Qualification must inspect effective
delegation and write authority, including OCI hooks and privileged or shared
workloads, and reject unsupported profiles. A scope name is not an ownership
credential, and `Delegate=true` alone does not say which principals have
effective access to the cgroup files.

This exact two-node profile (`v1.35.1+k3s1`, containerd `2.1.5-k3s1`, runc
`1.4.0`, systemd cgroup v2, Linux `6.8.0-147-generic`) is the selected first
qualification target. Existing placement and cgroup-ID observations are useful
inputs, not proof of exclusive ownership, event-time identity, or safe action
commit. Passing qualification does not imply support for other K3s versions,
cloud-managed nodes, or different Pod Security Admission settings.

### Observe runtime placement on two K3s nodes

On the pinned fixture with systemd `255.4-1ubuntu8.18`, two containers in the
same nonroot Pod ran in distinct `cri-containerd-<full ID>.scope` cgroups under
one Pod slice. The host observer matched each Kubernetes container ID to the
native containerd task listing, then checked the task PID and start time,
`/proc` cgroup membership, systemd's `ControlGroup`, and the cgroup inode.
It repeated the observations after same-name Pod recreation on each node.
Replacement Pods had new UIDs, full container IDs, and scope paths.

The sampled scopes had `Delegate=yes`; `cgroup.procs`, `cgroup.threads`, and
`cgroup.subtree_control` were owned by root with mode `0644`. Each sampled
process ran as UID 65532 with no effective capabilities and a read-only
cgroup v2 mount rooted at its scope. These observations cover the tested Pod
profile and live placement only. They do not establish who else can attach
tasks, behavior under shared or delegated cgroups, or continuity across
runtime outages. No daemon mounted the runtime socket or routed events by
workload. The fixture namespace and both guests' fixture cgroups were gone
after cleanup.

Passing log SHA-256:
`71845b67e17742464fdb2a71b201c9be13d1ddd0ab09b300e67a3a65d76785f9`.
Frozen harness SHA-256:
`2cf8ab6363bb5fcd91da38742b2a7ea87ce844a9624e176c08b946e9a61c19c9`.
The initial attempt stopped before observation: containerd had registered the
preloaded image's tag but not the digest-qualified reference. The passing run
checked that tag's exact OCI index digest on each node and used `Never` pull
policy.

### Qualify event-time identity and action commit

Test event-time capture separately from action commit. The event must carry
the token read from its actual cgroup. A delayed evaluator must also lose the
ability to commit after that token or its selected generation has been retired.
Exercise both orderings: revocation before an action commit must reject the stale
action, and commit before revocation must retire its writeback before a successor
can use it. Apply the check to kernel verdicts and delayed userspace actions;
a current `View.Lookup` or positive node receipt alone does not establish either
ordering. Verify actual nonroot outcomes for independently observed selected,
unrelated and host tasks before making selector status depend on the routing path.

`ActionLease` and `CommitFence` in `internal/workload/coordinator/commit.go`
provide the preparation-only userspace barrier for both orderings (revalidating
epoch, manifest digest, `View` freshness, identity lifetime, and selection digest
before running action/writeback, and retiring writeback on `Revoke` after any
in-flight commit completes). They are not wired into the daemon, controller, or
kernel and do not change `spec.selector` `Pending` status.

Coordinator tests use test-owned TLS HTTP, Unix fake gRPC servers, and proc/cgroup
fixtures only. Fixture construction bypasses filesystem-superblock checks
internally; there is no exported production bypass. The observation test below
does not exercise the coordinator or access the runtime socket.

## Check cgroup ID mapping on a real node

The opt-in observation test compares `bpf_get_current_cgroup_id()` from the
exec tracepoint to the cgroup v2 directory inode obtained via the same live
host PID. Run it on the host of a disposable Kubernetes node with an already
running test Pod on that node. The Pod needs `/bin/sh` and `sleep`, with UID
and GID `65532`, no privileges and no service account token. Build and copy
the test binary to the node:

```sh
CGO_ENABLED=0 go test -tags integration -c -o kube-cgroup.test ./internal/ebpf
```

Generate a fresh marker with `printf 'warmor-kube-cgroup-%s\n' "$(openssl rand -hex 12)"`.
On the node, run the test as root in the host namespaces:

```sh
sudo env WARMOR_KUBE_EXEC_MARKER="$marker" ./kube-cgroup.test \
  -test.v -test.run '^TestKubernetesExecCgroupObservation$' -test.timeout=65s
```

After `READY: Kubernetes exec cgroup observation`, use the same marker to
trigger and hold an exec in that Pod:

```sh
kubectl --context "$lab_context" -n "$lab_namespace" exec "$pod" -- \
  /bin/sh -c 'sleep 20; :' "$marker"
```

Require a real PASS on each node. This checks the ID relationship for the
observed process and kernel; it does not establish exclusive ownership, a
lifetime binding for delayed events, or a workload policy outcome.

On 2026-12-03 this test passed on two Ubuntu 24.04.5 AMD64 KVM guests running
Linux `6.8.0-147-generic`, K3s `v1.35.1+k3s1`, containerd `2.1.5-k3s1`, and
cgroup v2 with the systemd driver. It used the checked-in BPF objects from
`1230b4c`. Both Pods ran as UID/GID 65532; the tracepoint and host inode matched
on both nodes. The observer binary had SHA-256
`487100ac98407810a3bd6dc324056627621b98cb2f58bc9ee192bbc0c3eee749` on both guests.

## Probe event-time cgroup tokens on a real kernel

`TestCgroupEventLifetimeProbe` uses a separate, test-only BPF program. It
stores fixture tokens in `BPF_MAP_TYPE_CGRP_STORAGE` using open cgroup directory
FDs. At `sys_enter_execve`, the observer reads the ID and token from the same
RCU-protected cgroup object. It reports a zero token for a missing binding and
does not allocate storage in the hook. It only records the test cgroups.

From the repository root on Linux AMD64, build and copy both files to a
disposable node with host cgroup v2, kernel BTF, and `/usr/bin/id`:

```sh
clang-18 -g -O2 -target bpfel -mcpu=v1 \
  -c bpf/cgroup_lifetime_probe.bpf.c -o cgroup-lifetime-probe.o
CGO_ENABLED=0 go test -tags integration -c -trimpath \
  -o cgroup-lifetime.test ./internal/ebpf
```

On the node, run in the host PID and cgroup namespaces:

```sh
sudo env WARMOR_CGROUP_LIFETIME_PROBE_OBJECT=./cgroup-lifetime-probe.o \
  ./cgroup-lifetime.test -test.v -test.run '^TestCgroupEventLifetimeProbe$' \
  -test.count=5 -test.timeout=60s
```

The test delays reading until after token rotation, revocation, rebinding and
cgroup deletion. It checks that nonroot exec samples retain the token (or its
absence) observed for each event. The unrelated cgroup and same-path
replacement both have no token. The test does not force numerical ID reuse.

On 2026-12-03 the test passed five times on each of the two K3s guests described
above, using separate private host cgroups, and verified cgroup cleanup. The
tested ELF had SHA-256
`63df08a46faef22c794229f547078256f48d2fdc076005b0e91cba0a8aeff167`.
The test binary had SHA-256
`5aa41bfa29579cb591b090b9dd06726ba1d24804ddf21e468accacffc65e1561`.

No daemon code loads the probe. Runtime ownership, LSM support, Pod lifecycle,
and policy isolation remain unverified. Integration must coordinate token
retirement with binding freshness and fence asynchronous actions against the
active binding and selection generation at commit.

## Local validation (2026-11-14)

* `go test -race -count=30 -cover ./internal/workload/...`: passed; coordinator
  statement coverage 84.0% (not a proof of enforcement or race completeness).
* `GOMAXPROCS=2 go test -p 2 -race ./...`: passed.
* `GOMAXPROCS=2 go vet -p 2 ./...`: passed.

Coverage includes concrete adapter composition, authenticated fake Unix CRI,
deadlines/reconnect, malformed/untrusted PID claims, post-observation runtime
claim changes, outage lifetime retirement, paginated TLS Pod list/watch,
node filtering, opaque versions, recreation/delayed deletion, byte/object
budgets, proc/cgroup membership and namespace fixtures, PID start changes,
escape refusal, duplicate claims, incarnation gaps, retained-view revocation,
concurrent readers, expiry, shutdown, and event backpressure. Production host
mount acceptance and actual cgroup/BPF-ID equivalence remain real-node gates.

### PR44 review follow-ups

Exclusive cgroup ownership is now a separate default-off runtime contract, with
regressions for an already-shared cgroup whose second container cannot resolve,
retirement when ownership is unproven, and legitimate non-init child processes.
The fake Unix server uses `t.TempDir`, not a harness-specific directory. Long
temporary paths use a pinned `/proc/self/fd` directory address for the same
physical fixture; ownership, permission and symlink checks also run through that
fallback without skips. Test teardown and HTTP flush failures are checked, and
inventory copies use the dependency's typed `proto.CloneOf` API.

Follow-up validation with `GOTOOLCHAIN=go1.26.11 GOMAXPROCS=2`:

* `go test -p 2 -race -count=1 ./...`: passed.
* `golangci-lint run --timeout=5m --max-same-issues=0 --max-issues-per-linter=0 ./...`
  (v1.64.8): passed with no issue suppressions added.
