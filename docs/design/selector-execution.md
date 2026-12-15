# Selector execution: design decisions

Status: **design only, not implemented.** Every non-nil `WarmorPolicy.spec.selector`
(including `{}`) stays `Pending` on `main`. The first qualification target is
the documented two-node K3s/containerd profile below; this does not claim
support for that profile or any cloud Kubernetes service. For the first
workload-scoping milestone, unknown identities and positively identified host
processes use `audit-only` handling: no scope-specific policy is selected or
composed, and no policy-based enforcement is permitted. Existing event
telemetry is unchanged. This note records decisions and gates; it does not
change behavior or establish workload-scoped enforcement on any node.

Related: [node workload coordinator](node-workload-coordinator.md) (identity
producer and its "Still required before workload enforcement" list),
[WarmorPolicy controller](warmorpolicy-controller.md), and
[feature status](../STATUS.md).

## 1. What exists today

Four selector-related mechanisms exist. None of them routes enforcement by Pod labels.

| Mechanism | Where | Enforcing path? |
|---|---|---|
| `WarmorPolicy.spec.selector` (Kubernetes label semantics) | `internal/controller` rejects non-nil selectors as `SelectorNotSupported`; `internal/workload/selector.go` compiles them | No. The controller holds the policy `Pending`. |
| Identity join (cgroup ID + lifetime → Pod, labels, container) | `internal/workload/identity.go`, `internal/workload/coordinator` | No. No package under `cmd/` or the enforcer imports it. |
| Container bind by ID (`/api/v1/containers/bind`) | `internal/policyserver/containers.go`, `cmd/warmor-oci-hook` | Records container ID → policy bindings, plus PID and caller-supplied labels (the hook sends OCI annotations). Nothing evaluates those labels as a selector, and there is no cgroup token. |
| Containerd shim scope (`PolicyScope`) | `internal/container/policy_scope.go`, `internal/container/containerd_shim.go` | Records container ID → policy bindings with namespace and image, for the shim path only. It has no label selector and no cgroup token. |

The daemon scopes by **cgroup filter** (`--cgroup-filter`, or `auto` pod discovery)
and writes per-cgroup kernel rules. Its cgroup-to-container resolver is used for
escape detection and container start dating (`internal/enforcer/enforcer.go`).
Those rules are keyed by cgroup ID, not by Pod labels.

So today there is no path from "this Pod matches the selector" to "the kernel
applies this policy to that cgroup". Selector execution needs that path. It is
not a matter of removing the controller gate.

## 2. Decisions

### D1. Scope unit: cgroup subtree, not "process inside the container"

A kernel decision applies to the cgroup a task is in when the event fires.
Container runtimes move a process into the target container's cgroup before
`exec` (runc's init process), so that process is matched even though it is not
application code. Tetragon documents the same boundary and its maintainers
accepted it as correct ([cilium/tetragon#4826](https://github.com/cilium/tetragon/issues/4826)).

**Decision:** the enforced unit is the container's cgroup subtree. The docs must
say so, and the design must not claim "only processes running inside the
container". Runtime-process events from a container's cgroup count as in scope.

**Open (needs sign-off):** whether any action should exclude the runtime's own
transition (for example, a deny on `exec` that would block runc's setup). Default
recommendation: do not exclude it. Excluding it requires identifying runtime
processes, which is the same unverified trust problem as ownership (D3).

### D2. Attribution: a match without metadata must fail closed

Tetragon's issue shows that an event can match by cgroup and still lack container
metadata, because identity was captured at `execve` before the process moved
cgroups. Warmor's coordinator already models this as separate reasons. The rule
is:

- `Verified` with a matching Pod is the only result that can select a policy by
  labels.
- `UnknownCgroup`, `LifetimeMismatch`, `IncompleteIdentity` and
  `ConflictingIdentity` never select a Pod's policy and never count as "no match".
  For the first milestone, unknown identity and positively verified host identity
  both use `audit-only` handling. No scoped policy or node-wide fallback policy
  is evaluated for either scope. A later change that introduces scope baselines
  requires a separate design and explicit approval.
- An empty label set on a verified Pod is a real result. Unknown is not.

### D3. Runtime ownership is a prerequisite

Before any event is routed by selector, the stack must prove that the cgroup
belongs to exactly one container. The coordinator doc requires this
(`node-workload-coordinator.md`, "Qualify the ownership boundary before wiring
routing"). Live PID ownership is not enough. The proof must cover who can create
child cgroups, who can migrate tasks in, and whether Pods can delegate the cgroup.

Until that proof exists for a pinned runtime, the stack is **unsupported**, and
selectors stay `Pending`. This is the same fail-closed stance as today.

The selected first qualification profile is the documented two-node K3s
`v1.35.1+k3s1` fixture: containerd `2.1.5-k3s1`, runc `1.4.0`, systemd cgroup
v2, and Linux `6.8.0-147-generic`. Existing observations on this profile verify
runtime placement and cgroup-ID correspondence, not exclusive ownership or
event-time/action fencing. Qualification must establish the admission and
runtime conditions that prevent another workload from entering a selected
cgroup, and test the relevant lifecycle and privilege boundaries. A passing
result qualifies only this exact profile and tested Pod-security configuration.

Observations from one disposable single-node guest (2026-12-10): K3s
`v1.37.3+k3s1`, containerd `2.3.7-k3s1`, runc `1.5.3`, systemd cgroup driver,
Ubuntu 24.04, Linux `6.8.0-147-generic` with `bpf` in the active LSM list. This
is a second, unpinned stack. It does not qualify the pinned two-node fixture
(containerd `2.1.5-k3s1`, runc `1.4.0`) or any other stack, and it is not
ownership proof.

| Probe | Result |
|---|---|
| Two containers in one Pod | Distinct leaf cgroups (`cri-containerd-<id>.scope`) with distinct inodes. |
| Nonroot container (uid 1000) writes `cgroup.procs` or creates a child cgroup | Refused: `/sys/fs/cgroup` is mounted read-only (`ro,nsdelegate`). |
| Privileged `hostPID` Pod moves a task into another container's leaf cgroup | **Succeeded**, both through its own `rw` cgroup mount and from the host mount namespace. The moved tasks appeared in the victim's `cgroup.procs`. |
| Container restart after its init is killed (`restartCount` 1) | New container ID, new PID and new leaf inode. |
| Pod delete and recreate with the same name | New leaf inodes for both containers. No reuse was seen in this short run. |

Further probes on the same guest, run on 2026-12-11:

| Probe | Result |
|---|---|
| Ordinary child processes, including a `setsid` child | Stayed in the container's leaf cgroup. |
| Task replacement (`exec` in place) | PID, start time and cgroup were unchanged; only the executable changed. An identity of PID plus start time cannot detect replacement. |
| `kubectl exec` process | Joined the container's leaf cgroup, but its parent was the containerd shim, not the container init. Attribution by parent process would miss it. |
| Runtime ID to PID | `crictl inspect`, a `/proc/*/cgroup` scan and the first entry of `cgroup.procs` agreed on the init PID. |
| Leaf cgroup creator | A transient `cri-containerd-<id>.scope` systemd unit with `Delegate=yes`, owned `root:root`. No OCI hooks were configured. |
| Pod cgroup namespace | Differs from the host's. |
| Shared PID namespace Pod | Containers kept distinct leaf cgroups. |
| Root and nonroot Pods | `/sys/fs/cgroup` read-only in both. |
| Non-privileged Pod with `SYS_ADMIN` | Mounting cgroup2 and remounting `/sys/fs/cgroup` read-write were refused. The victim's `cgroup.procs` was unchanged. |
| `systemctl restart k3s` | `probe-a`'s container IDs, PIDs, start times and leaf inodes were identical before and after. |

The restart probe shows that container identity survives a K3s restart. It
does not test loss or reconnect of a lifecycle event stream, because nothing
consumed one. The `SYS_ADMIN` result is one Pod shape on one runtime. The
`exec` and `kubectl exec` results mean a routing design must key on the
cgroup, not on the process tree or on PID plus start time.

A `kill 1` sent from inside the container did not restart it, because PID 1
ignores signals it has no handler for. The restart row uses a host `kill -9`.

What this means for D3: any Pod that is privileged (or otherwise has a writable
cgroup mount and the authority to write `cgroup.procs`) can place tasks in
another workload's cgroup, so it would receive that workload's policy. Exclusive
ownership therefore cannot be assumed on a node that admits such Pods.

Pod Security admission at `baseline` closed that route on the same guest. In a
namespace with `pod-security.kubernetes.io/enforce=baseline`, the API server
rejected a privileged `hostPID` Pod, a Pod adding `SYS_ADMIN`, and a Pod with a
`hostPath` of `/sys/fs/cgroup`. A root Pod that `baseline` does admit had a
read-only `/sys/fs/cgroup`, could not write `cgroup.procs` or create a child
cgroup, and could not see the victim container's cgroup path. The victim's
`cgroup.procs` was unchanged. This covers only those Pod shapes. It does not
cover namespaces without the label, privileged system Pods, host-level
processes, or other admission gaps, so the label must be a checked prerequisite
for each selected namespace, not an assumption. The inode result does not show that IDs are never reused. It only
shows no reuse across a few deletions.

### D4. Lifetime: delayed actions must be revalidated at commit

A verdict can be computed from a valid identity and then acted on after the
container has been deleted and its cgroup ID reused. Two orderings must be
tested:

1. Revocation before action commit: the stale action is rejected.
2. Commit before revocation: the writeback is retired before a successor can use it.

Both the kernel verdict path and delayed userspace actions must pass. A current
`View.Lookup` result alone does not prove either ordering.

Current state in code:

- The daemon's `CgroupResolver` (`internal/container/cgroupmap.go`) keys only on
  the cgroup ID (the directory inode). Its header comment assumes ids are never
  reused while the system is up, and nothing enforces that. On a rescan, an ID
  already in the map keeps its old container info and start time, so a reused ID
  would inherit the previous container's identity.
- Kernel rule keys (`PolicyKey`, `DefaultDenyKey` in `internal/ebpf/policy_map.go`)
  hold the cgroup ID and no lifetime token, and `SetRule` takes none.
- The coordinator's `HostVerifier` already produces a per-cgroup lifetime token
  (`<boot_id>:<session>:<sequence>`, `internal/workload/coordinator/host_linux.go`),
  and `Snapshot.Lookup` enforces an exact `(cgroupID, lifetime)` match. These are
  userspace only and are not connected to the daemon, the enforcer or the resolver.
- Events carry no lifetime token, so there is nothing to compare against.

So D4 needs three things that do not exist yet: the verifier wired in, a way to
invalidate resolver entries when an inode is reused, and a decision on whether
the kernel keys carry a generation or whether revocation is handled purely by
retiring rules in userspace.

### D5. Node labels and the selector inputs are trust inputs

Tetragon warns that anyone who can edit node labels can change which policies a
node loads, including unloading an enforcement policy. Warmor's selectors match
Pod labels from the Kubernetes API, and the design must treat both as trust
inputs. Pod labels can be written by anyone with Pod `update` rights in the
namespace. The RBAC boundary must be stated, and enforcement policies should not
be gated on labels a tenant can set.

### D6. Failure is closed, and the status says why

Tetragon's `nodeSelector` fails open when the selector cannot be evaluated. Warmor
keeps the stricter rule:

- If identity or the selector cannot be evaluated on a node, the policy is not
  applied to that node's selected set, and it is reported as not-enforced in
  status (not silently dropped and not silently broadened).
- Status should distinguish "selector not evaluated" from "evaluated, no match".

### D7. Scope of this change

Selector execution is not a single PR. The minimum set, in order:

1. Qualify exclusive cgroup ownership on the selected pinned K3s profile (D3).
   Evidence is required before routing code.
2. Add event-time cgroup lifetime evidence to routed events and prove stale
   identity/selection generations cannot commit delayed actions or kernel
   writebacks (D4).
3. Wire verified identity and selector evaluation into the daemon as **audit-only**
   routing, with scope/status reporting (D2, D6). Unknown and known-host scopes
   receive no policy generation; do not broaden them to a node-wide policy.
4. Only after the commit-fence tests pass on real nonroot outcomes may kernel
   routing by selector be added, behind an explicit opt-in.
5. Remove the controller's `SelectorNotSupported` gate last, after steps 1–4 pass
   on a real multi-node cluster.

## 3. Not decided here

- Whether to use OCI runtime hooks for early identity. Warmor ships
  `warmor-oci-hook`, but it only binds by container ID, PID and policy ID (the
  image is used only to infer a policy ID, and annotations are sent as labels).
  It does not provide a cgroup token, so it cannot replace the coordinator's
  proof.
- Namespace-scoped policies (a Tetragon-style `TracingPolicyNamespaced`). Warmor's
  selector already requires a namespace, which gives a similar boundary.

## 4. Checks before implementation

- Each decision above has an owner and a test or evidence item named in
  `node-workload-coordinator.md`.
- No change removes the `SelectorNotSupported` gate, the `Pending` state, or the
  node-wide publication behavior.
- The docs keep the statement that selectors are not enforced until the gate is
  lifted.
