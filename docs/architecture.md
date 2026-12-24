# warmor Architecture

**Last Updated:** 2026-10-29
**Status:** Describes current `main`. See [Feature Status](STATUS.md) for the per-feature reference, including which Phase 9 intelligence features ship and which remain library-only.

---

## Overview

**warmor** (WebAssembly + Armor) is a cross-platform security enforcer that solves the "Policy Portability Problem" by using **WebAssembly (WASM) as the policy execution engine** and **platform-specific hooks as the enforcement mechanism**.

### The Core Innovation

Traditional security enforcers are platform-specific:
- Linux policies (eBPF, AppArmor, SELinux) don't work on Windows
- Windows policies don't work on macOS
- Each platform requires different expertise and tooling

**warmor decouples the "Brain" from the "Hands":**
- **WASM = Brain:** Portable policy logic that runs identically everywhere
- **Platform Hooks = Hands:** OS-specific syscall interception (eBPF, ESF, ETW)
- **Result:** Write-once-run-anywhere security policies

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Application Layer                        │
│              (Native apps making syscalls)                   │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│           Interception Layer (Platform-Specific)             │
│  ┌──────────┐    ┌──────────┐    ┌──────────────────┐      │
│  │   eBPF   │    │   ESF    │    │  eBPF-Windows/   │      │
│  │ (Linux)  │    │ (macOS)  │    │      ETW         │      │
│  │ MATURE   │    │ EXPER.   │    │  EXPERIMENTAL    │      │
│  └──────────┘    └──────────┘    └──────────────────┘      │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│              warmor Daemon (User Space)                      │
│  ┌────────────────────────────────────────────────────┐     │
│  │         WASM Runtime (Wazero)                      │     │
│  │  ┌──────────────────────────────────────────────┐  │     │
│  │  │        policy.wasm (The Brain)               │  │     │
│  │  │  - Evaluate event context                    │  │     │
│  │  │  - Apply security rules                      │  │     │
│  │  │  - Return: ALLOW / DENY / LOG                │  │     │
│  │  └──────────────────────────────────────────────┘  │     │
│  └────────────────────────────────────────────────────┘     │
│  ┌────────────────────────────────────────────────────┐     │
│  │         Platform Abstraction Layer                 │     │
│  │  - Unified event interface                         │     │
│  │  - Platform detection                              │     │
│  │  - Capability reporting                            │     │
│  └────────────────────────────────────────────────────┘     │
│  ┌────────────────────────────────────────────────────┐     │
│  │         Observability & Caching                    │     │
│  │  - Prometheus metrics                              │     │
│  │  - Structured logging (zerolog)                    │     │
│  │  - Decision cache (10k entries, TTL)               │     │
│  │  - Event sinks: stdout / file / webhook / syslog   │     │
│  └────────────────────────────────────────────────────┘     │
└─────────────────────────────────────────────────────────────┘
```

---

## Platform Support Matrix

| Platform | Status | Technology | Enforcement on `main` |
|----------|--------|------------|-------------|
| **Linux** | Most mature | eBPF tracepoints + LSM-BPF | Kernel `EPERM` for cached exec/connect/bind/listen/ptrace/mount denies (`--lsm-enforce`); detect-then-`SIGKILL` for everything else (including `file_open`) |
| **Windows** | Experimental beta | ETW (+ eBPF-for-Windows, never built or run in CI) | ETW: detect, then `TerminateProcess`. eBPF kernel blocking unverified. |
| **macOS** | Experimental, detection only | ESF | None: every AUTH event is answered ALLOW |

Latency and throughput are measured in [PERFORMANCE.md](PERFORMANCE.md); see [Performance](#performance-characteristics) for a summary.

---

## Component Architecture

### 1. Platform Abstraction Layer

**Purpose:** Provide a unified interface for all platforms while hiding platform-specific implementation details.

**Interface:**
```go
type Platform interface {
    Name() string
    Load(ctx context.Context) error
    Start(ctx context.Context, eventChan chan<- *api.Event) error
    Stop() error
    Close() error
    Capabilities() Capabilities
    PolicyMap() any
}

type Capabilities struct {
    ProcessMonitoring bool
    FileMonitoring    bool
    NetworkMonitoring bool
    Enforcement       bool
    LSMEnforcement    bool
}
```

**Implementations:**
- `LinuxPlatform` - eBPF-based monitoring and LSM enforcement (most mature)
- `WindowsPlatform` - ETW + eBPF-for-Windows (experimental)
- `DarwinPlatform` - ESF-based monitoring (experimental, detection only; requires cgo)

### 2. Event Processing Pipeline

```
Platform Hook → Raw Event → Parse → api.Event → WASM Policy → Decision → Action
```

**Event Types:**
```go
type Event struct {
    Type      EventType
    PID       uint32
    UID       uint32
    GID       uint32
    Comm      string
    Filename  string
    Timestamp int64
    Process   *ProcessEvent
    File      *FileEvent
    Network   *NetworkEvent
}
```

### 3. WASM Policy Engine

**Runtime:** Wazero (pure Go, no CGO dependencies)

**Policy Interface:**
```rust
#[no_mangle]
pub extern "C" fn evaluate_syscall(event_ptr: *const u8, event_len: usize) -> i32 {
    // Parse event
    // Apply rules
    // Return ACTION_ALLOW, ACTION_DENY, or ACTION_LOG
}
```

**Features:**
- Sandboxed execution in Wazero. A trap cannot crash the daemon. Each instance is capped at 16 MiB of linear memory and each evaluation at `--eval-timeout` (default 50 ms); exceeding either fails closed (DENY).
- Hot reload via SIGHUP
- Evaluation latency (target <100μs P95): measured P95 32μs for a compiled YAML policy and 55μs for the Rust `advanced` crate on a cache miss ([PERFORMANCE.md](PERFORMANCE.md))
- Two ABIs: JSON `evaluate_syscall(ptr,len)` and binary `evaluate_event`. The binary ABI is selected only when `evaluate_event` has signature `(i32) -> (i32)`; a wrong-signature export falls back to `evaluate_syscall` if present, and a module with neither is rejected.

### 4. Decision Cache

**Implementation:** fixed-capacity LRU (`container/list`) with a per-entry TTL (5 min). Get, Put and eviction are O(1); Get refreshes recency.

**Key Format:** a struct covering every field the host exposes to a policy (type, uid, gid, comm, filename, and the process/file/network sub-event fields). The PID is included only for event types whose policy reads it (see the fields-read declaration); declared policies that don't read the PID omit it, so new processes can hit.

**Limits:**
- 10,000 entry capacity
- Decisions that may depend on the wall clock or container age (temporal policies) are never cached.
- Undeclared policies (every Rust crate under `policies/`) are treated as reading everything, so their keys always include the PID: short-lived processes always miss (0% hit rate in benchmarks).

### 5. YAML Policy Compiler

**Purpose:** Allow non-Rust users to author policies declaratively via YAML, compiled to WASM.

**Pipeline:** `YAML → Parse/Validate → Rust codegen → cargo build --target wasm32-unknown-unknown → .wasm`

**Architecture:**
```
internal/compiler/
  ├── schema.go      ← YAML schema structs + validation
  ├── parser.go      ← Parse YAML, resolve $variables, validate
  ├── codegen.go     ← Generate Rust source from parsed policy
  └── build.go       ← Invoke cargo build, produce .wasm

cmd/warmor-compile/  ← CLI entry point
```

**YAML Schema:**
```yaml
name: my-policy
version: 1
variables:
  blocked: ["/usr/bin/nc", "/usr/bin/ncat"]
rules:
  - name: block-netcat
    event: process
    conditions:
      all:
        - path: { any_of: $blocked }
    action: deny
default_action: allow
```

**Condition Operators:** `eq`, `not`, `any_of`, `none_of`, `glob`, `gt`, `lt`, `gte`, `lte`, `starts_with`, `contains`

**Matchable Fields:**
- process: `pid`, `uid`, `gid`, `comm`, `path`, `args`
- file: `pid`, `uid`, `gid`, `comm`, `path`, `operation`, `flags`
- network: `pid`, `uid`, `gid`, `comm`, `operation`, `protocol`, `remote_addr`, `remote_port`, `local_port`

**Generated Rust follows the same ABI as hand-written policies:**
- Exports: `malloc(size)`, `evaluate_syscall(ptr, len) -> i32`
- Return values: 0=ALLOW, 1=DENY, 2=LOG

**Runtime compilation:** The daemon also accepts `.yaml`/`.yml` policy files directly and compiles them at load time. That needs `cargo` and the wasm32 target **on the enforcing host**, which the distroless image lacks. The YAML is always compiled from its own content (cached under the WASM cache directory by content hash); a sibling `.wasm` is never substituted for it.

**Temporal rules:** a rule's `temporal:` block is compiled into the same evaluator (the action applies outside the permitted window) and reads the ABI v3 wall clock and container age; see [Temporal Policies](temporal-policies.md).

**Validation:** unknown keys (including misspelled `default_action` or
`temporal`) are rejected; see the authoring guide.

### 6. Observability

**Metrics (Prometheus):**
- `warmor_events_total{action="ALLOW|DENY|LOG"}`
- `warmor_cache_hits_total`
- `warmor_cache_misses_total`
- `warmor_cache_size`
- `warmor_evaluation_latency_microseconds`
- `warmor_policy_info{path, version}`
- `warmor_events_processing_errors_total`
- `warmor_audit_denied_total`
- `warmor_events_processed_total{event_type}`, `warmor_events_dropped_total` (Windows monitors only; Linux readers block instead of dropping)
- `warmor_lsm_decisions_total{hook, action="deny|pass"}` (outcomes the kernel reports to userspace)
- `warmor_lsm_events_dropped_total{hook}` (LSM events dropped when the ring buffer is full)
- `warmor_policy_map_syncs_total{result="synced|failed|skipped_unmatchable|skipped_unsound|skipped_stale"}`, `warmor_ebpf_map_entries{map_name}`
- `warmor_ebpf_loader_status` (1 = requested kernel enforcement active, 0 = degraded)
- `warmor_wasm_exec_duration_seconds{policy_id}`, `warmor_wasm_exec_errors_total{policy_id, kind="timeout|error"}`
- `warmor_policy_loads_total{policy_id, status}`
- `warmor_agent_registrations_total{status}`, `warmor_agent_heartbeats_total{status}`, `warmor_agent_last_heartbeat_timestamp{agent_id}` (agents connected to a policy server)

**Grafana Dashboards** (provisioned via ConfigMap or JSON import):
- Events/sec rate, Actions breakdown (pie chart)
- Deny rate, Cache hit rate (gauges)
- P95/P99 evaluation latency (timeseries)
- Processing errors, Policy info

**Logging (Structured JSON):**
```json
{
  "level": "warn",
  "service": "warmor",
  "pid": 1234,
  "action": "DENY",
  "latency_us": 45,
  "cached": false
}
```

---

## Platform-Specific Implementations

### Linux (eBPF) - Most mature

**Architecture:**
```
Application → Syscall → eBPF Hook → Ring Buffer → warmor Daemon → WASM → Decision
```

**eBPF Programs:**
- `execve_monitor.bpf.c` - Process execution monitoring
- `openat_monitor.bpf.c` - File access monitoring
- `connect_monitor.bpf.c` - Network connection monitoring

**Key Features:**
- Kernel-space monitoring through ring buffers
- Tracepoints observe only. A deny for a tracepoint event is enforced by `SIGKILL` from userspace.
- Latency and throughput are measured in [PERFORMANCE.md](PERFORMANCE.md)

**Implementation Files:**
- `internal/platform/linux.go` - Platform implementation
- `internal/ebpf/loader.go` - eBPF program loader
- `bpf/*.bpf.c` - eBPF C programs

**Documentation:** [PLATFORM_LINUX.md](PLATFORM_LINUX.md)

### LSM-BPF Kernel Enforcement (Linux 5.7+, 5.8+ recommended — see [BPF Compatibility](BPF_COMPATIBILITY.md))

**Architecture:**
```
Application → Syscall → LSM Hook → Policy Map Lookup
  ├─ HIT + DENY  → return -EPERM (blocked in kernel, zero userspace latency)
  ├─ HIT + ALLOW → return 0 (permitted, no userspace trip)
  └─ MISS        → emit to ringbuf → WASM evaluates → decision compiled back into policy map
```

Unlike tracepoint-based monitoring, which observes syscalls after they begin, LSM-BPF hooks are **synchronous**. They run inline in the kernel security path and can return `-EPERM` before an operation completes. Known deny entries block in enforcement mode; misses normally allow unless an eligible exec/connect domain has opt-in kernel default-deny enabled.

**What reaches the map:** dynamic WASM decisions are written only for complete, scope-known **exec** (literal path) and **connect** (endpoint) tracepoint events whose decisions depend solely on kernel-key fields. Opt-in `--default-deny` preloads eligible exact compiled allowlists globally, subject to the cgroup filter. Bind, listen, ptrace and mount decisions are also written back, under their own exact keys, but only from an LSM-origin miss event (`lsmMissWriteback` in `internal/enforcer/enforcer.go`) and with no default-deny domain. Reload clears decisions. File (basename-only) decisions are not dynamically persisted. The map is an LRU_HASH with 65536 entries: eviction causes a miss (which denies in marked default-deny domains, otherwise allows).

**LSM Programs:**
- `lsm_exec.bpf.c` — `bprm_check_security` (can block exec on a map hit)
- `lsm_file.bpf.c` — `file_open` (observe only on `main`: no entries written)
- `lsm_connect.bpf.c` — `socket_connect` (can block connect on a map hit)
- `lsm_bind.bpf.c`, `lsm_listen.bpf.c`, `lsm_ptrace.bpf.c`, `lsm_mount.bpf.c` — can block on a map hit (`-EPERM` with `--lsm-enforce`); entries come only from userspace feedback

**Policy Map (BPF_MAP_TYPE_LRU_HASH):**
```c
struct policy_key {     // 288 bytes; unused bytes zero
    __u64 cgroup_id;    // 0 = global rule
    __u8  event_type;   // hook-specific
    __u8  family;
    __u8  port[2];      // network byte order
    __u8  address[16];  // IPv4 in first four bytes
    char  path[256];    // full literal hook string
    __u8  pad[4];
};

struct policy_value {
    __u8  action;       // 0=allow, 1=deny
    __u8  audit;        // 1=log even if allowed
    __u16 pad;
    __u32 hit_count;    // for metrics
};
```

**Two-Tier Lookup:**
1. Cgroup-specific: `policy_map[{cgroup_id, full identity, hook type}]`
2. Global fallback: `policy_map[{0, full identity, hook type}]`

Policy-derived exec keys cap at 127 bytes to respect the binary WASM ABI.
Long/unknown inputs do not populate the dynamic map. Exact pathname strings
are not inode/content or mount-namespace identities; see the [full contract
and limitations](design/kernel-default-deny.md#exact-identity-contract-and-limitations).

**WASM→BPF Feedback Loop (exec and connect from tracepoint events; bind, listen, ptrace and mount from LSM miss events):**
```
First occurrence:  LSM miss → allowed → event → WASM evaluates → DENY → SIGKILL + write decision to policy_map
Second occurrence: LSM hit → kernel allows/denies immediately (no userspace trip)
```

**Graceful Fallback:** If `CONFIG_BPF_LSM` is absent or the kernel lacks LSM-BPF support, the system falls back to tracepoint-only mode with a warning. The `--lsm-enforce` flag controls whether deny decisions are enforced or audit-only.

**Implementation Files:**
- `bpf/warmor_lsm.h` — Shared exact-key structs/maps; observation-only Unix watch hash helper
- `bpf/lsm_exec.bpf.c` — Exec enforcement
- `bpf/lsm_file.bpf.c` — File access hook
- `bpf/lsm_connect.bpf.c` — Network enforcement
- `bpf/lsm_{bind,listen,ptrace,mount}.bpf.c` — Additional hooks
- `internal/ebpf/lsm_loader.go` — Go LSM program loader
- `internal/ebpf/policy_map.go` — Policy map manager (userspace↔BPF)

---

### Windows (ETW + eBPF-for-Windows) - Experimental

> The ETW path is what CI exercises. The eBPF-for-Windows programs and driver have **never been built or run in CI**, so the kernel-blocking rows below are unverified.

**Per-event-type backends:** each event type is served by one backend,
chosen at startup.

| Event | eBPF-for-Windows (primary) | ETW (fallback) |
|---|---|---|
| Process | `process` hook (ntosebpfext): creation denied in the kernel | Kernel-Process: detect, then terminate |
| Network | `cgroup/connect4/6`, `recv_accept4/6`: rejected in the kernel | Kernel-Network: detect, then terminate |
| File | no hook exists | Kernel-File (always) |

```
eBPF hook ──(cached verdict)──▶ allow / reject in kernel
    │
    └─ ring buffer ─▶ daemon ─▶ WASM ─▶ decision ─▶ kernel map (next attempt)
ETW provider ─▶ daemon ─▶ WASM ─▶ decision ─▶ TerminateProcess (PID-reuse checked)
```

**Fallback:** eBPF is used when `ebpfapi.dll` and the driver are present and
the native images load and attach. Otherwise, per event type, the matching
ETW provider is enabled instead. `--no-lsm` forces ETW and `--require-lsm`
makes eBPF mandatory.

**Implementation Files:**
- `internal/platform/windows.go` - Platform implementation
- `internal/platform/etw/` - ETW consumer (fallback; always used for files)
- `internal/platform/efw/` - eBPF-for-Windows loader and kernel policy maps
- `bpf-windows/` - eBPF-for-Windows programs (network, process)

**Documentation:** [PLATFORM_WINDOWS.md](PLATFORM_WINDOWS.md)

### macOS (ESF) - Experimental, detection only

> On `main` the ESF client answers **every AUTH event with ALLOW**. The cgo code is not compiled in CI, and release binaries are built without cgo.

**Architecture:**
```
Application → Syscall → ESF Hook → ESF Client → warmor Daemon → WASM → Decision
```

**ESF Event Types:**

**AUTH Events (could block; always answered ALLOW on `main`):**
- `ES_EVENT_TYPE_AUTH_EXEC` - Process execution
- `ES_EVENT_TYPE_AUTH_OPEN` - File open
- `ES_EVENT_TYPE_AUTH_CREATE` - File creation

**NOTIFY Events (Monitoring):**
- `ES_EVENT_TYPE_NOTIFY_EXIT` - Process termination
- `ES_EVENT_TYPE_NOTIFY_WRITE` - File write
- `ES_EVENT_TYPE_NOTIFY_CONNECT` - Network connection

**Key Features:**
- ESF event monitoring
- AUTH event enforcement: not implemented (always ALLOW)
- System Extension required
- Full Disk Access required

**Implementation Files:**
- `internal/platform/darwin.go` - Platform implementation
- `internal/platform/esf/client.go` - ESF client (cgo)
- `macos/SystemExtension/` - System Extension config

**Documentation:** [PLATFORM_MACOS.md](PLATFORM_MACOS.md)

---

## Data Flow

### Event Capture Flow

```
1. Application makes syscall
   ↓
2. Platform hook intercepts (eBPF/ETW/ESF)
   ↓
3. Raw event data captured
   ↓
4. Platform-specific parser converts to api.Event
   ↓
5. Event sent to daemon via channel
   ↓
6. Daemon receives event
```

### Policy Evaluation Flow

```
1. Check decision cache
   ├─ HIT → Return cached decision
   └─ MISS → Continue
   ↓
2. Serialize event to bytes
   ↓
3. Call WASM policy function
   ↓
4. WASM evaluates rules
   ↓
5. Return decision (ALLOW/DENY/LOG)
   ↓
6. Cache decision
   ↓
7. Log action
   ↓
8. Update metrics
```

### Enforcement Flow

```
1. Receive decision from WASM
   ↓
2. Compile decision into BPF policy map (if LSM active)
   ↓
3. If ALLOW → Allow syscall to proceed
   ↓
4. If DENY (and not --audit) → act (platform-specific)
   ├─ Linux: SIGKILL the process (after the fact). If the kernel map already
   │         had a deny entry (exec/connect/bind/listen/ptrace/mount, --lsm-enforce), the kernel
   │         refused it with -EPERM before this point.
   ├─ Windows (ETW): TerminateProcess (PID reuse checked)
   ├─ Windows (eBPF): kernel map entry for next attempt (unverified)
   └─ macOS: nothing (AUTH always answered ALLOW)
   ↓
5. If LOG → Allow but log event
```

### LSM Kernel Fast-Path (Linux only)

```
1. LSM hook fires (7 hooks):
   - bprm_check_security (exec)
   - file_open
   - socket_connect / socket_bind / socket_listen
   - ptrace_access_check
   - sb_mount
   ↓
2. Construct full operation key (literal filename/comm/fstype or endpoint)
   ↓
3. Lookup policy_map[{cgroup_id, full identity, event_type}]
   ├─ HIT + action=DENY → return -EPERM (blocked, emit audit event)
   ├─ HIT + action=ALLOW → return 0
   └─ MISS → emit event to lsm_events ringbuf, return 0 (default-allow)
   ↓
4. On MISS: userspace WASM evaluates; DENY → SIGKILL. For exec, connect,
   bind, listen, ptrace and mount, an eligible result is written back to
   policy_map. File decisions are not.
   ↓
5. Next identical operation with the same exact key in the same cgroup → kernel fast path
```

---

## Performance Characteristics

Measured latency, throughput and resource numbers (historical, not remeasured
for current `main`) are in [PERFORMANCE.md](PERFORMANCE.md) and the
[status snapshot](STATUS.md#8-historical-performance--not-remeasured-for-this-snapshot).

---

## Security Considerations

### Privilege Requirements

**Linux:**
- Root/CAP_BPF required for eBPF
- Kernel blocking applies only to operations with a map entry. Everything else is detect-then-kill, which a fast process can race.

**Windows:**
- Administrator required for ETW/eBPF
- ETW: User-space (can be bypassed)
- eBPF: Kernel-level (cannot be bypassed)

**macOS:**
- Root required for ESF
- System Extension approval required
- Full Disk Access required
- No enforcement on `main`

### WASM Sandbox

**Isolation:**
- No file system access
- No network access
- No syscall access
- Memory-safe execution

**Resource Limits:**
- 16 MiB per-instance linear memory cap (`internal/wasm/runtime.go`)
- Per-evaluation deadline, `--eval-timeout` (default 50 ms). A policy that exceeds either fails closed: the decision becomes DENY (`internal/wasm/context.go`)

### Attack Surface

**Minimal:**
- WASM policies cannot crash daemon
- Platform hooks are read-only
- No external dependencies in hot path
- Structured logging prevents injection

---

## Deployment Architectures

### Standalone Mode

```
┌─────────────────┐
│  warmor-daemon  │
│  + policy.wasm  │
└─────────────────┘
```

**Use Case:** Single-host protection

### Kubernetes DaemonSet (Helm Chart)

```
┌──────────────────────────────────────────────────┐
│                  Kubernetes Cluster               │
│                                                  │
│  ┌─────────────┐  ┌─────────────┐               │
│  │   Node A    │  │   Node B    │   ...          │
│  │ ┌─────────┐ │  │ ┌─────────┐ │               │
│  │ │ warmor  │ │  │ │ warmor  │ │               │
│  │ │DaemonSet│ │  │ │DaemonSet│ │               │
│  │ └─────────┘ │  │ └─────────┘ │               │
│  └─────────────┘  └─────────────┘               │
│                                                  │
│  ┌────────────────────────────────────────────┐  │
│  │ Prometheus  →  Grafana Dashboards          │  │
│  │ ServiceMonitor scrapes /metrics on :9090   │  │
│  └────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────┘
```

**Use Case:** Cluster-wide enforcement with centralized observability

**Helm chart includes:**
- DaemonSet with privileged eBPF access, host PID/network namespace, read-only root filesystem and NetworkPolicies
- Metrics Service, ServiceMonitor, Prometheus alert rules and Grafana dashboard ConfigMap
- Optional `WarmorPolicy` controller (`controller.enabled`) with RBAC, probes/metrics on 9091 and a node-wide effective-policy ConfigMap
- Optional validating admission webhook for `WarmorPolicy` CREATE/UPDATE (`webhook.enabled`), served by the controller pod with provisioned TLS or cert-manager
- Optional single-writer `warmor-server` Deployment mode (`server.enabled`) with mTLS/JWT Secrets, ReadWriteOnce state, health listener on 9090 and optional metrics on 9091
- Baked-in compiled default policy (or `policy.existingConfigMap` in standalone mode)

**Install:** working on `main` (kind e2e-tested for the standalone audit path; controller/webhook/server modes are render-tested). In-cluster kernel enforcement needs BPF-LSM nodes, and Pod selectors stay `Pending`. See [Feature Status](STATUS.md#5-container-runtime-and-kubernetes).

### Distributed Mode with mTLS

```
┌─────────────────────────────────────────────────────────────┐
│                    warmor-server (Policy Hub)                │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────────┐ │
│  │  REST    │  │ Policy Store │  │  A/B Testing Engine   │ │
│  │  API     │  │ (WASM, vers.)│  │  (consistent hash)    │ │
│  └──────────┘  └──────────────┘  └───────────────────────┘ │
│  ┌──────────────────────────────────────────────────────┐   │
│  │          mTLS + JWT Auth (Ed25519/HMAC-SHA256)       │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
          ▲  mTLS           ▲  mTLS           ▲  mTLS
          │                 │                 │
┌─────────────────┐ ┌──────────────┐ ┌──────────────────────┐
│  warmor-daemon  │ │ warmor-daemon│ │  warmor-daemon       │
│  (Agent A)      │ │ (Agent B)    │ │  (Agent C)           │
└─────────────────┘ └──────────────┘ └──────────────────────┘
```

**Use Case:** Fleet management and centralized policy distribution. The Helm chart can deploy this single-writer server as `server.enabled=true` (with ReadWriteOnce state, mTLS/JWT and daemon server mode), while the static manifests remain a manual alternative. Per-container policy, containerd integration and consuming the OCI hook's bindings are **not implemented** on `main`. Downloaded policies are signature-verified by the daemon when `--verify-key` is set.

### Monitoring Stack

```
┌──────────────────────────────────────────────────────────────┐
│                                                              │
│   warmor-daemon ──(metrics:9090)──▶ Prometheus ──▶ Grafana  │
│                                                              │
│   Alert rules ship in deploy/prometheus and the Helm chart,  │
│   and reference metrics the daemon updates (events, LSM      │
│   decisions, policy loads, heartbeats, WASM errors, drops    │
│   and warmor_ebpf_loader_status).                            │
│                                                              │
└──────────────────────────────────────────────────────────────┘
```

**Use Case:** Real-time security posture visibility, automated alerting

---

## Technology Stack

### Core Technologies
- **Go 1.26+** - Daemon implementation
- **Rust (pinned in `rust-toolchain.toml`)** - Policy implementation
- **WASM** - Policy execution engine
- **Wazero** - Pure Go WASM runtime

### Platform Technologies
- **Linux:** eBPF, cilium/ebpf library
- **Windows:** ETW, eBPF-for-Windows
- **macOS:** Endpoint Security Framework

### Security & Auth
- **Ed25519** - Certificate generation, policy signing, JWT (EdDSA)
- **mTLS** - Mutual TLS for agent↔server communication
- **HMAC-SHA256** - JWT token signing (shared-secret mode)

### CLI & UX
- **Bubble Tea** - Terminal UI framework (warmorctl)
- **Lipgloss** - TUI styling and layout

### Container Runtime
- **CRI-O / OCI hook** - `warmor-oci-hook` (experimental: no auth/TLS, bindings unused)
- **containerd** - library code only (`internal/container`), not wired
- **Kubernetes** - Helm chart (working, e2e-tested) and raw DaemonSet manifest (experimental; configures the daemon through flags, with `WARMOR_SERVER_TOKEN` as the only env var it reads)

### Observability
- **Prometheus** - Metrics collection (events, cache, evaluation latency)
- **Grafana** - Pre-built dashboards with auto-provisioning
- **Alert Rules** - Deny rate spikes, heartbeat failures, load errors
- **zerolog** - Structured logging

---

## Development Phases

Phase and per-feature status is tracked in [STATUS.md](STATUS.md); the
forward-looking roadmap is in [PRD.md](PRD.md) (§7.1 is its single source of truth).

## Future Enhancements

- Wiring the remaining library-only features (canary auto-rollback, fleet drift comparison, workload routing) into the daemon and server
- Signed-assignment telemetry attribution (sealed pending a signed attribution contract)
- Verified eBPF-for-Windows enforcement and macOS ESF blocking
- Network policy (L3/L4 filtering via XDP)
- Distributed tracing (OpenTelemetry spans per event)

---

## References

### Documentation
- [Product Requirements](PRD.md)
- [Feature Status](STATUS.md)
- [Operations Guide](operations.md)
- [Linux Platform Guide](PLATFORM_LINUX.md)
- [Windows Platform Guide](PLATFORM_WINDOWS.md)
- [macOS Platform Guide](PLATFORM_MACOS.md)
- [Security Posture](SECURITY_POSTURE.md)
- [BPF Compatibility](BPF_COMPATIBILITY.md)

### External Resources
- [eBPF Documentation](https://ebpf.io/)
- [WASM Specification](https://webassembly.org/)
- [Wazero Runtime](https://wazero.io/)
- [Microsoft ETW](https://docs.microsoft.com/en-us/windows/win32/etw/)
- [eBPF-for-Windows](https://github.com/microsoft/ebpf-for-windows)
- [Apple ESF](https://developer.apple.com/documentation/endpointsecurity)

---

**Last Updated:** 2026-10-29  
**Status:** Describes current `main`; see [Feature Status](STATUS.md)
