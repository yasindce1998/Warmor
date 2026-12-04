# Durable policy-server state

Production `warmor-server` startup requires authenticated TLS and `--state-file`:

```sh
install -d -m 0700 /var/lib/warmor-server
WARMOR_JWT_SECRET="your-secret" warmor-server \
  --tls-cert server.crt --tls-key server.key \
  --state-file /var/lib/warmor-server/state.json \
  --policy-dir /srv/warmor-policies --verify-key policy-signing.pub
```

Authentication flags (`--tls-cert`/`--tls-key`, `--ca-cert` for mTLS,
`--jwt-secret`, `--insecure` for development) follow the normal server setup;
see [Policy server and mTLS](operations.md#policy-server-and-mtls). The
durable-state-specific startup requirement is the mandatory `--state-file` above.

## Guarantees and boundaries

- A versioned checksummed snapshot contains immutable revision bytes/signatures,
  targeting and active versions, agent registrations/labels and heartbeats,
  rollouts, container bindings/owners, and bounded management history. Uploaded
  source files are not needed afterward. Opening with `--verify-key` re-verifies
  every retained revision.
- Every successful mutation writes a temporary file (mode 0600 on POSIX), syncs
  it, replaces the snapshot atomically, and syncs the directory. Windows uses write-through
  replacement. Promotion/abort and rollout state changes share one transaction.
  Failures before replacement restore in-memory state. A post-replacement sync
  failure has an indeterminate crash outcome: the request fails and subsequent
  mutations are refused until restart.
- A process lock (`state.json.lock`) rejects simultaneous writers. Keep the
  parent directory private on a local filesystem with reliable rename, sync, and
  advisory-lock semantics. Never unlink/replace the lock file while a server is
  running. This backend is not replicated/high-availability storage.
  On Windows, files inherit the parent directory's DACL; configure it to grant
  access only to the service identity, SYSTEM and administrators. POSIX mode bits
  are not a substitute for Windows ACLs. Native tests verify private DACL
  inheritance through snapshot replacement rather than interpreting mode bits.
- Corrupt/unsupported state fails startup, without resetting state. Checksums
  detect accidental corruption, not administrator modification or backup replay.
  Assignment authentication and anti-replay are separate protocol concerns (see
  [explicit opt-in signed deployment mode](SIGNED_POLICY_ASSIGNMENTS.md)). Drift
  data and canary counters are not retained; this does not enable auto-rollback.
- Runtime owners derive from the authenticated JWT subject or verified
  certificate identity, never JSON. Other runtimes cannot replace/delete an
  existing binding. Admins can manage any binding; updating preserves its owner.
  Container IDs are global within the store. Runtime identities must be stable.
- Priority ties resolve by ascending policy ID. Active rollouts block direct
  activation, active uploads, and policy deletion; staging remains allowed.

## Resource limits

Defaults: 256 MiB snapshot, 128 MiB retained WASM, 16 MiB/module, 1,024 policies,
128 revisions/policy, 10,000 agents, 4,096 rollouts, 10,000 bindings, and the latest
10,000 management audit entries. Labels allow 64 pairs (256-byte keys, 4,096-byte
values). A conservative metadata-encoding bound may reject state before the
snapshot reaches its exact byte limit. Runtime bind bodies are limited to 64 KiB.
Agent-reported active policy IDs, digests and activation errors are bounded to
256, 64 and 4,096 bytes respectively and included in snapshot-size accounting.
Retention limits reject mutations; they never silently evict revisions. Durable
heartbeats do not consume management-history entries.

`--state-max-bytes`, `--state-max-wasm-bytes`, and `--state-max-agents` adjust the
main deployment bounds; embedded users can configure every `StoreLimits` field.
This simple backend serializes the complete snapshot on each mutation, including
heartbeats. Benchmark your fleet/heartbeat rate; large fleets should use a future
database/journal backend.

### Measure durable heartbeat cost

Run the store benchmark on the filesystem planned for the state file. Point
`TMPDIR` to a private directory on that filesystem so the benchmark uses the
same storage; Go creates a temporary store and does not touch live state.

```sh
TMPDIR=/path/to/private/benchmark-dir go test -run '^$' \
  -bench '^BenchmarkDurableHeartbeat$' -benchtime=2s -count=3 ./internal/policyserver
```

The Linux benchmark cycles through pre-registered agents with one retained
23 KiB policy revision. It measures serial transactions, including encoding,
file sync, atomic replacement and directory sync. Example ranges from three
local runs (Linux AMD64 under WSL2, ext4, Core Ultra 5 135U, Go 1.26.6):

| Registered agents | State file size | Mean time per heartbeat across runs | Sustained heartbeats/s |
| ---: | ---: | ---: | ---: |
| 10 | 34 KiB | 8.3–9.5 ms | 105–120 |
| 100 | 69 KiB | 8.4–9.9 ms | 101–120 |
| 1,000 | 416 KiB | 14.5–15.5 ms | 64–69 |

At the default 30-second interval, 1,000 agents average about 33 heartbeats/s
before policy fetches and management writes. Bursts, larger snapshots and
slower storage can consume the apparent headroom. This microbenchmark omits
HTTP/TLS, concurrent request queueing and production policy history. Qualify
the target fleet with its actual retained state, burst patterns and storage;
measure tail latency and errors during a rollout and recovery drill.

### Measure authenticated heartbeat bursts

On Linux, run the opt-in test against a private scratch directory on the
deployment filesystem. Pass a separate directory containing copies of the WASM
revisions to retain; the test loads regular `.wasm` files in filename order as
revisions of a single policy, with the last revision active. Without
`-fleet-history` it uses one bundled fixture. It creates its own durable store
and uses JWT-authenticated HTTPS on loopback.

```sh
TMPDIR=/path/to/private/scratch go test -v -count=1 -timeout=12m \
  -run '^TestDurableHeartbeatTLSCapacity$' ./internal/policyserver -args \
  -fleet-agents=1000 -fleet-rounds=20 -fleet-burst=20 \
  -fleet-burst-interval=600ms -fleet-history=/path/to/copied/revisions
```

Each round sends one heartbeat per agent. Bursts do not overlap; a late burst
starts as soon as the previous one completes. The example schedules 1,000
heartbeats every 30 seconds. Compare request p95/p99 with the time from the
scheduled burst start to completion: the latter includes delays from previous
bursts. The test reports throughput and errors and reopens the durable snapshot
to verify that every agent's final-round acknowledgement survived a clean
close. Compare the figures with the deployment's latency budget. The test uses a
shared client connection pool and the production authentication handler. By
default it sends only heartbeats. Use `-fleet-mixed-every=N` to add one policy
lookup, one WASM download, and one administrative agent-list request alongside
every Nth heartbeat burst.
The test checks the assignment identity, downloaded bytes, and agent-list
response and reports separate latency and error totals for each request type.
These are read requests against a fixed assignment. Deployment qualification
also requires per-agent network behavior, registration, signature verification,
management writes, rollout transitions, a soak, and recovery on the target
topology.

One local WSL2/ext4 run with 1,000 agents, four compiled fixture revisions
(8,391 bytes total), and a 431 KiB snapshot completed 2,000 heartbeats with
zero errors at 33.4/s. Request p95/p99 were 472/514 ms; scheduled-to-completion
p95/p99 were 476/517 ms. Reopening the snapshot and checking all 1,000 final
acknowledgements took 16 ms. Use this as a baseline for the test, not a fleet
capacity limit or a production latency budget.

A second local run with the same pacing and fixtures added all three reads to
each burst (`-fleet-mixed-every=1`). All 2,000 heartbeats and 300 reads succeeded.
Heartbeat request p95/p99 were 442/504 ms; scheduled-to-completion p99 was
512 ms. Request p99 was 89 ms for policy lookups, 109 ms for WASM downloads,
and 94 ms for admin agent lists (100 samples each). All 1,000 final heartbeats
were present after reopening the snapshot. This single run does not establish
the overhead of mixed traffic or a deployment capacity limit.

## Backup and restore

Stop the server and copy `state.json` to protected backup storage. Atomic
replacement also allows a consistent read from a running server, but may omit
mutations committed after the file was opened. Do not copy temporary/lock files
as state. To restore, stop all writers, copy the backup to the state path with
mode 0600 on POSIX (a private DACL on Windows), and restart. Restore deliberately
restores that backup's active versions and rollout cohorts; it is not monotonic anti-replay. Corrupt state is
never automatically replaced by backup or empty state.

## Recover a failed fleet rollout

For the reference server's legacy rollout API, record the known-good policy ID,
revision and WASM SHA-256 and the expected agent IDs **before** starting a
rollout. Keep a copy of the exact WASM and its detached signature if signing is
enabled. The server's policy `wasm_hash` describes the latest upload, so after
staging a newer revision it is not an authoritative digest for the baseline.
Use the recorded digest of the known-good bytes instead.

1. Stop ramping. For an **active** rollout, use `DELETE /api/v1/admin/rollouts/{id}`
   over authenticated TLS and confirm `status: aborted` with `GET` on the same
   endpoint. This resets assignments; an offline agent can still run the
   candidate. A completed rollout cannot be aborted. If the rollout completed,
   validate the preserved module (and its signature with the production
   verification key, if required), then upload the known-good bytes as a new
   revision with `PUT /api/v1/admin/policies/{id}` and `stage: false`. Use the
   returned `active_version` and the known-good digest in step 2.
   See the [rollout API examples](canary-rollout.md#typical-workflow).
2. Poll `GET /api/v1/admin/agents` over authenticated TLS. Compare every
   expected agent ID against the response and require a `last_heartbeat` after
   the recovery action, matching `policy_id`, `policy_version` and `policy_hash`,
   and no `activation_error`. Set a deadline based on the configured poll and
   heartbeat intervals. Missing agents, stale heartbeats, wrong identities and
   activation errors mean recovery is incomplete. A fresh acknowledgement is
   a node self-report; verify the required enforcement posture separately.
3. If the server cannot come up, use [backup and restore](#backup-and-restore)
   with all writers stopped. Confirm the restored rollout state first: a backup
   taken during a rollout can resume serving the candidate. Then repeat the
   acknowledgement check. If an agent cannot load its local policy, see
   [offline revision recovery](design/policy-activation.md#server-managed-disk-layout).
   Correct the server's assignment before reconnecting a locally recovered
   agent, or it can fetch the unwanted candidate again.

For signed fleet assignments, use an [authorized signed rollback](SIGNED_POLICY_ASSIGNMENTS.md#replay-protection-and-legitimate-rollback)
with a fresh sequence. The legacy abort API and restoring an old snapshot do not
override the agent's replay protection. A fleet-wide recovery drill is still
required before claiming the production recovery gate.

### Local two-node legacy recovery

The reference server and canary agent ran on one Ubuntu 24.04.5 AMD64 KVM
guest, and the baseline agent ran on a second. Both were K3s `v1.35.1+k3s1`
nodes with Linux `6.8.0-147-generic` and cgroup v2. The fleet components ran as
host services over TLS with distinct JWT agent principals. Receipt
mode was off. Enforcement used opt-in atomic generations and `--require-lsm`
with an exact, private test cgroup per node.

The test checked successful nonroot execution of both probe files before either
daemon started. It then required fresh acknowledgements for the exact policy ID,
version and SHA-256, plus independent exec allow/`EPERM` outcomes as UID/GID
65534. The 50% rollout changed the canary's outcomes while leaving the baseline
unchanged. The server was stopped, its private state was restored to a new path,
and the original upload files were removed. Both agents retained their outcomes
while the server was offline. The restored server recovered the same rollout
cohorts and received new acknowledgements. Manual abort returned both agents to
the baseline, which the canary still enforced after restarting with the server
offline. The drill stopped all test services and removed the test cgroups and
live credentials.

The local run on 2026-12-03 used both binaries from the clean AMD64 build of
[`c904feb`](https://github.com/yasindce1998/Warmor/commit/c904feb29c38c0279e5f49e7041a1c5e72341f5d)
([PR #91](https://github.com/yasindce1998/Warmor/pull/91)). SHA-256 digests:

| Input or evidence | SHA-256 |
|---|---|
| `warmor-daemon` | `dfc51dfc9b2dd2b3ec121f18136a45042b1f7749f43b9338d85506a46f22a795` |
| `warmor-server` | `05cc22953a0012a7bd6ec6302b743ba02503dd05b86aada2fe33e895fd09a5a5` |
| `fleet-two-nodes-pr91.log` | `18668eb93c1ac05b641e45295465af0d8e862e95904371d92b4d4881b8e24ec2` |

This lab result covers legacy fleet assignment recovery. Signed assignments,
automatic rollback, Kubernetes pod lifecycle and selector isolation need
separate evidence.

## Embedded API compatibility

`NewStore()` and `NewServer` without `ServerConfig.Store` remain ephemeral.
Inject `OpenStore(path, StoreOptions{VerifyKey: pub})` through `ServerConfig.Store`
and close it **after** server shutdown. Supply the key on open, not only later,
to validate restored modules. `RegisterAgentChecked` and `MarkStaleAgentsChecked`
report durability/limit errors; legacy `RegisterAgent` returns nil on failure,
and legacy `MarkStaleAgents` cannot report errors. Network handlers should use the
checked variants. Binary, signature, selector, label, and rollout getters now
return defensive copies.
