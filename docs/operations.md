# Operations Guide

Running warmor beyond the first manual test: systemd deployment, fleet
management with `warmor-server`/`warmorctl`, mTLS, monitoring, and container
runtime integration. For first-time setup see
[GETTING_STARTED.md](../GETTING_STARTED.md); for flags see
[PLATFORM_LINUX.md](PLATFORM_LINUX.md).

> **Status:** see [Feature Status](STATUS.md) for current feature status.

## Run as a systemd service

```bash
sudo install -D -m 0644 crypto.wasm /etc/warmor/policy.wasm
sudo tee /etc/systemd/system/warmor.service <<EOF
[Unit]
Description=Warmor eBPF Security Daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/warmor-daemon --policy /etc/warmor/policy.wasm --audit
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now warmor
```

Swap `--audit` for `--lsm-enforce` once you trust the policy. In standalone mode,
`SIGHUP` reloads the policy file; see [activation limits](design/policy-activation.md)
before relying on reload for continuous kernel protection. With `--server`,
local `SIGHUP` reload is rejected: publish changes through the policy server so
one fleet owner controls activation, acknowledgement and failure recovery.

## Policy server and mTLS

Agents can download their policy from `warmor-server` instead of a local
file. The server refuses to start without authentication. Supported modes:

| Server flags | Agent / runtime auth | Admin API |
|--------------|---------------------|-----------|
| `--ca-cert --tls-cert --tls-key` | client certificate | admin JWT (needs `--jwt-secret`; disabled otherwise) |
| `--tls-cert --tls-key --jwt-secret` | JWT, role `agent` / `runtime` | admin JWT |
| `--jwt-secret` (plain HTTP) | JWT, role `agent` / `runtime` | admin JWT |
| `--insecure` (development only) | none | none |

Mutual TLS between agents and the policy server:

**Agent identity is credential-bound:** a JWT's `sub`, or the verified client
certificate's CommonName, must exactly equal `--agent-id` (hostname if omitted).
Use a unique credential per node. Shared generic certificates/tokens that
previously registered under arbitrary IDs must be replaced before upgrading.
The starter certificate produced by the TUI has CommonName `warmor-agent`; it
identifies only that agent ID, not an entire fleet. Admin JWTs retain administrative
cross-agent access. An agent can download only its currently assigned revision.
Registration labels sent by an agent are stored in `reported_labels` for
visibility only and never authorize policy selection, WASM download, or canary
telemetry cohorts. Assign operator-authoritative `labels` via the admin API:
`PUT /api/v1/admin/agents/{id}/labels` with body `{"labels":{"env":"prod"}}`
(requires an admin JWT). Existing deployments using labeled policy selectors
must set authoritative agent labels via this endpoint when upgrading; policies
with an empty selector `{}` still match unlabeled agents.
When both an Authorization header and a client certificate are supplied, the
bearer token determines API identity/role; an invalid token is not bypassed by
falling back to the certificate.

```bash
# Server (agents authenticate with client certificates; the admin API
# requires an admin JWT signed with --jwt-secret)
warmor-server \
  --addr :8443 \
  --tls-cert ./certs/server.crt \
  --tls-key ./certs/server.key \
  --ca-cert ./certs/ca.crt \
  --jwt-secret "$WARMOR_JWT_SECRET" \
  --policy-dir ./policies

# Agent; the downloaded policy replaces --policy
warmor-daemon \
  --policy /var/lib/warmor/policy.wasm \
  --server https://warmor-server:8443 \
  --tls-cert ./certs/agent-01.crt \
  --tls-key ./certs/agent-01.key \
  --tls-ca ./certs/ca.crt \
  --agent-id agent-01  # certificate CommonName must be agent-01
```

`--ca-cert`, `--tls-cert` and `--tls-key` must be supplied as a consistent
set; `--jwt-secret` may also be given via `WARMOR_JWT_SECRET`. Agents using
token auth pass `--server-token` (or `WARMOR_SERVER_TOKEN`) instead of a
client certificate. Admin `wasm_path` values must point inside
`--policy-dir`; without it, policies cannot be created or updated over the
API.

Policies downloaded from the server are signature-verified when the daemon
runs with `--verify-key` (see
[Policy Toolchain](policy-toolchain.md#detached-signatures-daemon-and-policy-server)).

## warmorctl TUI

`warmorctl` is an interactive terminal UI for `warmor-server`. It has no
subcommands.

```bash
go install github.com/yasindce1998/warmor/cmd/warmorctl@latest

# The admin API needs a JWT with the admin role (--token or $WARMOR_TOKEN);
# --ca-cert trusts a private CA; --client-cert/--client-key for mTLS servers
export WARMOR_TOKEN=<admin-jwt>
warmorctl --server https://warmor-server:8443 --ca-cert ca.crt --client-cert admin.crt --client-key admin.key
```

Tabs:
- **Dashboard** — agent and policy summary from the server
- **Agents** — registered agents, heartbeat status, assigned policies
- **Policies** — list, create, update and delete policies
- **Rollouts** — percentage rollout overview (view-only; create, ramp and abort via the admin API, see [Canary Rollout](canary-rollout.md))
- **Certs** — press `g` to generate a CA plus server and agent certificates, or
  `s` to generate a policy-signing key pair

There is no non-interactive `warmorctl certs generate` command. For signing
keys you can also use `warmor-policy-bundle --keygen`.

## Monitoring stack

```bash
cd deploy/
docker compose -f docker-compose.monitoring.yml up -d
```

This starts:
- **Prometheus** on `http://localhost:9091`, which scrapes warmor metrics
- **Grafana** on `http://localhost:3000` with a pre-provisioned dashboard (login: admin/warmor)

The daemon exports events, cache, evaluation-latency, policy, LSM-decision,
policy-load, heartbeat, WASM-exec and loader-status metrics on `--metrics-port`
(default 9090); see [architecture.md](architecture.md#6-observability) for names
and [Feature Status](STATUS.md) for status.

## Container runtime integration

### CRI-O / OCI hook (experimental)

```bash
sudo cp deploy/crio/warmor-hook.json deploy/crio/warmor-hook-stop.json /etc/containers/oci/hooks.d/
```

`warmor-oci-hook` reports container start/stop to `warmor-server`
(`/api/v1/containers/bind`). On `main`:

- It has no auth or TLS, so it only works against `warmor-server --insecure`.
- The server stores the bindings but nothing consumes them, so there is no
  per-container policy yet.

### containerd / per-container policy

Not available on `main`. There are no `--containerd-socket` or
`--per-container-policy` flags. `internal/container` is library-only.

## Kubernetes

The Helm chart in `deploy/helm/warmor` installs and the daemon runs — a kind
e2e test in CI (`scripts/kind-e2e.sh`) verifies install → pods Ready →
policy loaded → metrics serving.

```bash
helm install warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor
```

The image bakes in a default policy (`deploy/default-policy.yaml`, compiled
to `/etc/warmor/policy.wasm` at build time). To use your own policy, compile
it where the Rust toolchain is available and reference the resulting binary:

```bash
warmor-compile -o policy.wasm my-policy.yaml
kubectl create configmap warmor-policy --from-file=policy.wasm
helm install warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor \
  --set policy.existingConfigMap=warmor-policy
```

Caveats on `main`:

- Most hosted clusters and kind nodes lack `CONFIG_BPF_LSM`, so in-cluster
  the daemon runs tracepoint-only observe mode. Kernel enforcement needs
  `daemon.lsmEnforce: true` **and** nodes with BPF-LSM enabled.
- `spec.selector` is not executed yet: selector-bearing `WarmorPolicy`
  resources remain `Pending` (see [CRD usage](crd-usage.md)).
- `deploy/kubernetes/warmor-daemonset.yaml` (the static manifests) targets
  server-managed agents and expects mTLS secrets and a reachable
  `warmor-server`; the chart can now deploy a single-writer
  `warmor-server` itself (below).

### Manage policies as Kubernetes objects

Instead of compiling policies out of band, enable the WarmorPolicy
controller and `kubectl apply` policies directly — the controller
compiles them and every agent hot-reloads (see
[CRD usage](crd-usage.md)):

```bash
helm upgrade warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor \
  --set controller.enabled=true
kubectl apply -f my-policy.yaml   # kind: WarmorPolicy
kubectl get wp                    # watch for Published (the default mode)
```

### Admission webhook for WarmorPolicy

The chart can run an optional validating admission webhook in the controller
pod for `WarmorPolicy` CREATE/UPDATE. It follows the Cilium/KubeArmor pattern of
validating Kubernetes policy CRs at admission while node application stays
asynchronous and reported through status. It uses the same validation as the
controller and daemon, rejects invalid policies at apply time with HTTP 422,
and warns (but admits) resources carrying `spec.selector` because those still
stay `Pending`. It is not a Pod admission controller.

```bash
helm upgrade warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor \
  --set controller.enabled=true \
  --set webhook.enabled=true \
  --set webhook.existingSecret=warmor-webhook-tls \
  --set-string webhook.caBundle="$(base64 -w0 ca.crt)"
```

The Secret must hold `tls.crt`/`tls.key` valid for
`<release>-webhook.<namespace>.svc`; `webhook.caBundle` is the base64 PEM CA.
Alternatively set `webhook.certManager.enabled=true` and
`webhook.certManager.issuerRef.name=<issuer>` to have cert-manager issue and
inject the certificate (mutually exclusive with `webhook.existingSecret`).
`webhook.failurePolicy` defaults to `Ignore` so API writes still succeed if
the webhook is unavailable (invalid CRs then land and report `phase=Error`);
use `Fail` if writes must be blocked whenever validation is down. NetworkPolicy
ingress to the controller pod is opened on `webhook.port` (default 9443); that
port cannot be 9091 (probes/metrics) or collide with the node receipts listener.

### Policy server Deployment mode

`server.enabled=true` deploys the policy server (`warmor-server`) and points
the daemon at it instead of a local ConfigMap policy. It is mutually exclusive
with `controller.enabled` and `policy.existingConfigMap` because the daemon has
one policy source. Provision the referenced Secrets first:

- `server.tlsSecretName`: server `tls.crt`/`tls.key` and the `ca.crt` that
  signed agent certificates
- `server.jwtSecretName`: key `jwt-secret` for admin/agent JWTs (mounted as
  `WARMOR_JWT_SECRET`)
- `server.agentTLSSecretName`: `ca.crt`, `agent.crt`, `agent.key` for the
  DaemonSet

```bash
helm upgrade warmor oci://ghcr.io/yasindce1998/warmor/charts/warmor \
  --set server.enabled=true \
  --set server.tlsSecretName=warmor-server-tls \
  --set server.jwtSecretName=warmor-server-jwt \
  --set server.agentTLSSecretName=warmor-server-agent-tls
```

The server Deployment is a single replica with `Recreate` strategy and a
ReadWriteOnce state volume (`server.state.size` or `server.state.existingClaim`);
it is a local single-writer snapshot store, not HA or replicated. Daemons use
their node name as `--agent-id`, persist downloaded policies under
`server.agentStateHostPath`, and seed from the baked policy through
`--policy-fallback`. The health listener serves plain HTTP `/health` and
`/ready` on port 9090; readiness is local process readiness, not fleet health
or proof that a policy is applied. Optional Prometheus metrics (`warmor_drift_*`)
use `server.metricsPort` (default 9091; `0` disables the port, arg, scrape
annotations and NetworkPolicy ingress). The server NetworkPolicy allows DNS
egress only and ingress on health/metrics plus TLS 8443 from daemons.
