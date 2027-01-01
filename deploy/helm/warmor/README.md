# warmor Helm chart

Deploys the warmor daemon as a DaemonSet with an optional monitoring stack
(ServiceMonitor, Prometheus alerts, Grafana dashboard), an optional WarmorPolicy
controller and admission webhook, and an optional single-writer `warmor-server`
Deployment mode for fleet-managed agents.

**Deployment safety:** read [Runtime safety and validation limits](RUNTIME-SAFETY.md)
before enabling enforcement. Default scope is continuous exact-ID pod discovery;
it covers all pods, not labels. The chart rejects contradictory posture,
conflicting ports and incomplete TLS/webhook settings. `make deploy-audit
DRY_RUN=true` compiles, validates and renders the selected policy without
accessing a cluster.

The Kubernetes integration follows patterns established by CNCF security
projects such as Cilium and KubeArmor: Kubernetes-native policy CRDs with
admission-time validation kept separate from asynchronous node application,
explicit opt-in for privileged datapaths, bounded single-writer control-plane
state, and conservative fail-closed handling for unsupported workload scoping.
It shares no code with those projects and claims no feature parity.

> **Status: working on `main`.** The chart installs and the daemon runs —
> verified end-to-end by a kind test in CI (`scripts/kind-e2e.sh`): install →
> pods Ready → policy loaded → metrics serving. The image bakes in a
> compiled default policy, so no Rust toolchain is needed on the nodes.
> The default is **audit-only**: denies are reported, nothing is killed or blocked.
> On nodes without `CONFIG_BPF_LSM` (including many kind/hosted setups), kernel
> blocking is unavailable even when explicitly requested — see
> [Known issues](#known-issues).

## Install

```bash
helm install warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor
```

Or from a checkout:

```bash
helm install warmor deploy/helm/warmor/
```

`image.tag` currently defaults to `latest`; use `image.digest=sha256:<64 lowercase
hex characters>` for immutable deployment (also `controller.image.digest` or
`server.image.digest` when those modes are enabled). Digest overrides tag for
daemon, validator, controller and server images.

## Custom policies

The image ships with a default policy compiled at build time
(`deploy/default-policy.yaml` → `/etc/warmor/policy.wasm`). To deploy your
own, compile it where the Rust toolchain lives and mount the binary:

```bash
warmor-compile -o policy.wasm my-policy.yaml
kubectl create configmap warmor-policy --from-file=policy.wasm
helm install warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor \
  --set policy.existingConfigMap=warmor-policy
```

The ConfigMap must hold the binary under the `policy.wasm` key; it is
mounted over `/etc/warmor`. Do not ship YAML policies to the cluster — the
daemon compiles YAML on the node at startup, and the distroless image has
no `cargo`.

## Values

| Key | Default | Description |
|-----|---------|-------------|
| `image.repository` / `image.tag` / `image.pullPolicy` | `ghcr.io/yasindce1998/warmor` / `latest` / `IfNotPresent` | Daemon image (also used by the init container) |
| `imagePullSecrets` | `[]` | Image pull Secrets for controller and server pods |
| `daemon.logLevel` | `info` | `--log-level` |
| `daemon.statsInterval` | `30s` | `--stats-interval` |
| `daemon.metricsPort` | `9090` | `--metrics-port`; also the scrape port |
| `daemon.auditMode` | `true` | Pass `--audit`: no termination or blocking; contradictory enforcement flags are rejected |
| `daemon.lsmEnforce` | `false` | Pass `--lsm-enforce`: kernel-level blocking (EPERM) for cached exec/connect denies. Requires `CONFIG_BPF_LSM=y` and `bpf` in `/sys/kernel/security/lsm` on the nodes |
| `daemon.requireLSM` | `false` | Pass `--require-lsm`: fail to start unless BPF-LSM enforcement can be loaded |
| `daemon.defaultDeny` | `false` | Pass `--default-deny`: preload the policy's static allow rules and refuse (EPERM) exec/connect the policy does not allow. Requires `daemon.lsmEnforce` and an allowlist policy (`default_action: deny` + exact `eq` rules); misses stay allowed when the policy is not eligible. See [the design](https://github.com/yasindce1998/warmor/blob/main/docs/design/kernel-default-deny.md) |
| `daemon.cgroupFilter` | `auto` | Continuously discover exact pod/descendant container IDs; empty sets cover nobody. Explicit paths are exact IDs, not recursive selectors |
| `daemon.cgroupReconcileInterval` | `1s` | Polling lag before new cgroups are covered |
| `daemon.confirmNodeWidePolicy` | `false` | Required to disable audit or watch all namespaces; auto scope includes Warmor/system pods |
| `daemon.dropSysAdmin` | `false` | Opt-in minimal capability profile for Linux ≥5.8: drops `SYS_ADMIN` while keeping `BPF`, `PERFMON` (and `KILL` in enforce mode) |
| `daemon.metricsBindAddress` | `""` | All interfaces by default; loopback breaks kubelet HTTP probes |
| `hostPaths.cgroup` / `.cgroupMount` / `.kernel` | `/sys/fs/cgroup` / `/host/sys/fs/cgroup` / `/sys/kernel` | Host cgroup/kernel sources and container cgroup mount passed to the daemon |
| `policy.existingConfigMap` | `""` | ConfigMap (with a `policy.wasm` key) mounted over `/etc/warmor`; empty = use the policy baked into the image |
| `resources` | requests 100m/128Mi, limits 500m/256Mi | Daemon container resources |
| `tolerations` / `nodeSelector` / `affinity` | Linux amd64 nodes | Keep mandatory OS/architecture selectors for current images |
| `serviceAccount.create` / `.name` / `.annotations` | `true` / auto / `{}` | Service account for the daemon |
| `podAnnotations` / `podSecurityContext` | — | Pod-level annotations / security context |
| `priorityClass.*` | enabled, value 1000000000 | PriorityClass for the daemon pods (1000000000 is the K8s maximum for user-defined classes) |
| `updateStrategy` | `RollingUpdate`, `maxUnavailable: 10%` | DaemonSet update strategy |
| `networkPolicy.enabled` / `.extraEgress` | `true` / `[]` | Restrict daemon egress; also renders controller, optional server and webhook-access policies |
| `controller.nodeReceipts.hostNetworkSourceCIDRs` | `[]` | Optional observed host-network source addresses (`/32` or `/128`) for controller TCP 9443 ingress when receipts and NetworkPolicy are enabled |
| `controller.enabled` / `.watchAllNamespaces` / `.resyncPeriod` | `false` / `false` / `10m` | Optional WarmorPolicy controller (see [Optional controller and upgrades](#optional-controller-and-upgrades)) |
| `controller.image.*` | `ghcr.io/yasindce1998/warmor-controller` | Controller image, pull policy and digest override |
| `controller.replicas` / `.leaderElection.*` | `1` / disabled | Optional `coordination.k8s.io/v1` `Lease` leader election for active-passive HA controller replicas (standbys keep serving the admission webhook; incompatible with `signedPublication` and `nodeReceipts` with >1 replica) |
| `controller.podDisruptionBudget.*` | disabled (`minAvailable: 1`) | Optional `policy/v1` `PodDisruptionBudget` for `component: controller` (requires `controller.enabled` and `controller.replicas >= 2`) |
| `controller.emitEvents` | `false` | Emit sanitized best-effort `core/v1` `Event` objects on `WarmorPolicy` status transitions (`events` `create` RBAC) |
| `controller.clusterPolicies.enabled` | `false` | Watch cluster-scoped `ClusterWarmorPolicy` (`cwp`) CRs alongside namespaced `WarmorPolicy` CRs (`ClusterRole` RBAC; incompatible with `nodeReceipts` and `signedPublication`) |
| `controller.nodeReceipts.*` | disabled | Opt-in authenticated node receipts; requires audience, TLS Secret, CA ConfigMap and a complete node roster |
| `controller.signedPublication.*` | disabled | Opt-in signed controller publication envelope; see the controller trust design |
| `server.enabled` | `false` | Deploy a single-writer policy server and point daemons at it; mutually exclusive with `controller.enabled` and `policy.existingConfigMap` |
| `server.image.*` | `ghcr.io/yasindce1998/warmor-server` | Server image, pull policy and digest override |
| `server.tlsSecretName` / `.jwtSecretName` / `.agentTLSSecretName` | `""` | Required Secrets for `server.enabled`: server TLS+CA, `jwt-secret`, and agent `ca.crt`/`agent.crt`/`agent.key` |
| `server.verifyKeyConfigMap` / `.policyDirClaimName` | `""` | Optional Ed25519 verification key ConfigMap and ReadWriteOnce policy directory PVC |
| `server.state.existingClaim` / `.size` / `.storageClassName` | `""` / `1Gi` / `""` | ReadWriteOnce state volume for the single writer (chart-owned PVC unless `existingClaim` is set) |
| `server.agentStateHostPath` / `.pollInterval` | `/var/lib/warmor` / `30s` | Host-local daemon policy state path and agent poll interval |
| `server.metricsPort` | `9091` | Server Prometheus metrics (`0` disables the arg, port, annotations and NetworkPolicy ingress) |
| `server.resources` | requests 100m/128Mi, limits 500m/512Mi | Server container resources |
| `webhook.enabled` | `false` | Optional WarmorPolicy validating admission webhook served by the controller pod (requires `controller.enabled` and TLS settings; see [Admission webhook](#admission-webhook)) |
| `webhook.port` | `9443` | Webhook HTTPS port in the controller pod; must not be 9091 or collide with enabled node receipts on 9443 |
| `webhook.failurePolicy` | `Ignore` | `Ignore` keeps API writes available if the webhook is down; `Fail` rejects writes when validation is unavailable |
| `webhook.existingSecret` / `.caBundle` | `""` | Operator-provisioned `tls.crt`/`tls.key` Secret and base64 PEM CA when cert-manager is not used |
| `webhook.certManager.enabled` / `.issuerRef` | `false` / `{}` | Issue and inject the webhook certificate with cert-manager; mutually exclusive with `webhook.existingSecret` |
| `podDisruptionBudget.enabled` / `.minAvailable` | `false` / `1` | Optional integer floor for daemon pods during Eviction API requests |
| `networkPolicy.*` | enabled | Optional `metricsFrom`, `webhookFrom`, `apiServerCIDRs`, `daemonEgressCIDRs`, and `extraEgress` selectors; empty lists keep existing default reachability |
| `serviceMonitor.*` | disabled | Prometheus Operator ServiceMonitor |
| `grafana.dashboardEnabled` | `false` | ConfigMap with the Grafana dashboard |
| `alerting.*` | disabled | PrometheusRule with deny-rate, daemon-down, error-rate, loader-failure, dropped-events, WASM-error, map-sync, and (when `controller.enabled`) controller readiness/reconcile alerts |

DaemonSets have no `scale` subresource, so a disruption budget cannot use
`maxUnavailable` or a percentage. The chart no longer creates a budget by
default. On upgrade, remove the legacy `podDisruptionBudget.maxUnavailable`
value and either disable the budget or explicitly enable it with an integer
`minAvailable`. When reusing Helm values, export and edit the old settings and
upgrade with `--reset-values -f <edited-values>`. This affects only Eviction API
requests, not the DaemonSet's `updateStrategy` or `kubectl drain --ignore-daemonsets`.

## Optional controller and upgrades

`controller.enabled=true` compiles WarmorPolicy resources and publishes a single
node-wide effective policy. Its HTTP probes and pod-annotated metrics use port
9091, separate from the daemon metrics Service. Controller `/ready` means a
recent successful **local reconciliation**, including last-good retention after
invalid edits; it does not attest node application. CR publication is
`phase=Published` with `Published=True`, while `Applied` stays `Unknown`.
See [authenticated node receipts](../../../docs/design/authenticated-node-receipts.md)
for the opt-in receipt configuration and CNI-specific ingress behavior.

Apply `crds/warmorpolicy-crd.yaml` explicitly before controller upgrades: Helm
does not upgrade schemas under `crds/`. The additive status schema retains old
fields for compatibility but does not fabricate node counts or `lastApplied`.
See [runtime safety](RUNTIME-SAFETY.md) and the
[controller contract](../../../docs/design/warmorpolicy-controller.md) for
recovery, signing and selector limits.

### Admission webhook

`webhook.enabled=true` adds a `ValidatingWebhookConfiguration`, Service and
controller listener for `WarmorPolicy` CREATE/UPDATE. It rejects invalid specs
with HTTP 422 using the same validation as controller/daemon reconciliation,
and admits selector-bearing resources with a warning because they still remain
`Pending`. It does not admit Pods and does not evaluate selectors.

Provide either `webhook.existingSecret` with `tls.crt`/`tls.key` for
`<release>-webhook.<namespace>.svc` plus `webhook.caBundle`, or enable
`webhook.certManager.enabled=true` with an `issuerRef` (the two Secret options
are mutually exclusive). Controller NetworkPolicy ingress is opened on
`webhook.port`. The default `failurePolicy: Ignore` favors API availability;
set `Fail` if policy writes must be rejected whenever the webhook is down.

### Policy server Deployment mode

`server.enabled=true` deploys `warmor-server` as a single replica with
`Recreate` strategy, a ReadWriteOnce state volume, mTLS/JWT Secrets and a
ClusterIP Service on 8443. The DaemonSet switches to server mode with
`--agent-id $(NODE_NAME)`, agent certificates, a host-local policy path and
`--policy-fallback` for fresh nodes. `server.enabled` is mutually exclusive
with `controller.enabled` and `policy.existingConfigMap` because the daemon has
one policy source.

The server has a plain HTTP health listener on 9090 (`/health`, `/ready`) and
optional Prometheus metrics on `server.metricsPort` (default 9091). Readiness
is local process readiness, not fleet health, node acknowledgement or proof of
policy activation. Its NetworkPolicy allows DNS egress only and ingress on
health/metrics plus TLS 8443 from daemon pods. State is a local single-writer
snapshot, not HA or replicated; provisioning the TLS/JWT Secrets, signing
verification key or policy directory PVC is an operator responsibility.

## What works today

- Install → daemon Running → metrics and health endpoints, verified by the
  kind e2e test in CI (`k8s-e2e` job)
- Policy loading from the image (compiled at build time) or from a
  user-supplied ConfigMap (`policy.existingConfigMap`)
- The `validate-policy` init container loads the actual `.wasm` in a
  throwaway WASM runtime before the daemon starts
- Metrics: scrape annotations, ServiceMonitor, alert rules (they reference
  the daemon's real metric names) and the Grafana dashboard
- Flag passthrough: `--audit`, `--lsm-enforce`, `--require-lsm`,
  `--default-deny`, `--cgroup-filter`, log level, stats interval, metrics
  port
- Opt-in controller (`controller.enabled`), validating admission webhook
  (`webhook.enabled`), and single-writer policy server Deployment
  (`server.enabled`) rendered and tested by chart render tests; they are not
  yet exercised end-to-end by the kind smoke test

## Known issues

To opt into enforcement after validating policy and scope, explicitly set
`daemon.auditMode=false,daemon.confirmNodeWidePolicy=true`. Kernel blocking needs
`daemon.lsmEnforce=true,daemon.requireLSM=true` and suitable nodes; it refuses an
unsupported node. Policies remain node-wide unless cgroup filtering restricts
them; disabling audit can affect host processes as well as pods.

Everything below is open on `main`; see
[Feature Status](https://github.com/yasindce1998/warmor/blob/main/docs/STATUS.md)
for the tracked items.

1. **No kernel enforcement on most clusters.** Kind nodes and typical
   hosted clusters lack `CONFIG_BPF_LSM`, so the daemon degrades to
   tracepoint-only monitoring (or detect-then-`SIGKILL` if audit is explicitly disabled). Set
   `daemon.lsmEnforce: true` on BPF-LSM nodes for kernel blocking;
   `daemon.requireLSM: true` makes the daemon refuse to start without it.
2. **Pod selectors are not executed.** The optional controller publishes one
   node policy; selector-bearing resources (including `selector: {}`) remain
   Pending, and the admission webhook only warns about them. Omit the selector
   only for intended node-wide publication.
3. **Policy server mode is single-writer, not HA.** `server.enabled` deploys
   one `warmor-server` replica with local ReadWriteOnce state and local process
   readiness. The DaemonSet is then fleet-managed by that server rather than a
   ConfigMap or controller policy; TLS Secrets and certificate provisioning are
   operator-supplied.

Static manifests in `deploy/kubernetes/` are an audit-first policy-server example
requiring certificates and a deployed server. Prefer the validated chart for
standalone/ConfigMap, controller or server-managed deployments. No live
enforcement test was run for this runtime-safety unit/render test suite; see the
isolated capability matrix.

## Authenticated activation receipts

Receipts are disabled by default. Explicit mode requires operator-provisioned
controller TLS and daemon CA trust, a dedicated projected bound-pod token audience
and a complete `controller.nodeReceipts.requiredNodes` roster. It adds only the
opt-in TokenReview/named-Node and namespaced daemon-identity read permissions.
See [the receipt contract and trust limitations](../../../docs/design/authenticated-node-receipts.md).
Receipts are authenticated **self-reports, not attestation**. Consumers must
honor `status.receiptExpiresAt`; publication alone never means Applied.
