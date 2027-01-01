#!/usr/bin/env bash
# kind e2e test for the Helm chart (docs/operations.md, deploy/helm/warmor).
#
# Builds the image (or reuses WARMOR_IMAGE), loads it into a fresh kind
# cluster, installs the chart and verifies the daemon actually runs: pods
# Ready, policy loaded, metrics served. This is the test that fails when
# the chart stops starting.
#
# Usage: ./scripts/kind-e2e.sh [image-tag]
#        WARMOR_IMAGE=warmor:e2e ./scripts/kind-e2e.sh   # skip the build
set -euo pipefail

TAG="${1:-warmor:e2e}"
IMAGE="${WARMOR_IMAGE:-}"
CLUSTER="warmor-e2e"
RELEASE="warmor-e2e"
KCTX=(--context "kind-$CLUSTER")
DIAGNOSTICS_DIR="${WARMOR_E2E_DIAGNOSTICS_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/warmor-kind-e2e-diagnostics}"

for tool in docker kind kubectl helm curl; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 1; }
done

collect_diagnostics() {
  # Run before deleting the cluster, including when Helm --wait fails before
  # the explicit pod wait. Keep every read bounded and avoid policy contents,
  # kubeconfigs, Secrets and full environment dumps in CI logs/artifacts.
  echo "--- collecting failed kind e2e diagnostics" >&2
  kubectl "${KCTX[@]}" --request-timeout=10s get nodes -o wide || true
  kubectl "${KCTX[@]}" --request-timeout=10s get daemonsets,deployments,pods -o wide || true
  kubectl "${KCTX[@]}" --request-timeout=10s describe pods \
    -l "app.kubernetes.io/instance=$RELEASE" || true
  kubectl "${KCTX[@]}" --request-timeout=10s get events \
    --sort-by=.metadata.creationTimestamp || true
  local container component
  for container in validate-policy warmor controller; do
    component=daemon
    if [ "$container" = controller ]; then component=controller; fi
    kubectl "${KCTX[@]}" --request-timeout=10s logs \
      -l "app.kubernetes.io/instance=$RELEASE,component=$component" -c "$container" \
      --tail=100 --timestamps=true --prefix=true || true
    kubectl "${KCTX[@]}" --request-timeout=10s logs \
      -l "app.kubernetes.io/instance=$RELEASE,component=$component" -c "$container" \
      --previous --tail=100 --timestamps=true --prefix=true || true
  done
  if kubectl "${KCTX[@]}" --request-timeout=10s get namespace warmor-server-e2e >/dev/null 2>&1; then
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-server-e2e get deployments,daemonsets,pvc,pods -o wide || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-server-e2e logs \
      -l "app.kubernetes.io/instance=warmor-srv,component=server" -c server \
      --tail=100 --timestamps=true --prefix=true || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-server-e2e logs \
      -l "app.kubernetes.io/instance=warmor-srv,component=daemon" -c warmor \
      --tail=-1 --timestamps=true --prefix=true 2>/dev/null \
      | grep -v '"message":"policy_evaluation"' | tail -n 100 || true
    if [ -n "${NODE_IP:-}" ]; then
      curl -sf --max-time 5 "http://$NODE_IP:9090/metrics" 2>/dev/null \
        | grep '^warmor_agent_registrations_total' || true
    fi
  fi
  if kubectl "${KCTX[@]}" --request-timeout=10s get namespace warmor-receipts-e2e >/dev/null 2>&1; then
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-receipts-e2e get deployments,daemonsets,pods,warmorpolicy -o wide || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-receipts-e2e logs \
      -l "app.kubernetes.io/instance=warmor-rcp,component=controller" -c controller \
      --tail=100 --timestamps=true --prefix=true || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-receipts-e2e logs \
      -l "app.kubernetes.io/instance=warmor-rcp,component=daemon" -c warmor \
      --tail=-1 --timestamps=true --prefix=true 2>/dev/null \
      | grep -v '"message":"policy_evaluation"' | tail -n 100 || true
  fi
  if kubectl "${KCTX[@]}" --request-timeout=10s get namespace warmor-signed-e2e >/dev/null 2>&1; then
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-signed-e2e get deployments,daemonsets,pods,warmorpolicy -o wide || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-signed-e2e get configmap warmor-sig-signed-policy -o jsonpath='{.metadata.annotations}{"\n"}' || true
    for epod in enroll-ctl enroll-dm; do
      kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-signed-e2e logs "pod/$epod" --timestamps=true 2>/dev/null || true
    done
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-signed-e2e logs \
      -l "app.kubernetes.io/instance=warmor-sig,component=controller" -c controller \
      --tail=100 --timestamps=true --prefix=true || true
    kubectl "${KCTX[@]}" --request-timeout=10s -n warmor-signed-e2e logs \
      -l "app.kubernetes.io/instance=warmor-sig,component=daemon" -c warmor \
      --tail=-1 --timestamps=true --prefix=true 2>/dev/null \
      | grep -v '"message":"policy_evaluation"' | tail -n 100 || true
  fi
}

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    # Diagnostic/storage failures must not hide the original Helm/probe error
    # or prevent deletion of this disposable test cluster.
    if mkdir -p "$DIAGNOSTICS_DIR"; then
      collect_diagnostics >"$DIAGNOSTICS_DIR/diagnostics.log" 2>&1 || true
      cat "$DIAGNOSTICS_DIR/diagnostics.log" >&2 || true
    else
      collect_diagnostics >&2 || true
    fi
  fi
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  return "$status"
}
trap cleanup EXIT

if [ -z "$IMAGE" ]; then
  echo "--- building image $TAG"
  docker build -f deploy/Dockerfile -t "$TAG" "$(dirname "$0")/.."
  IMAGE="$TAG"
fi

echo "--- creating kind cluster"
kind create cluster --name "$CLUSTER" --wait 60s
kind load docker-image "$IMAGE" --name "$CLUSTER"

echo "--- installing chart"
helm install "$RELEASE" deploy/helm/warmor/ \
  --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
  --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
  --set image.pullPolicy=Never \
  --wait --timeout 300s

echo "--- waiting for daemon pods"
kubectl --context "kind-$CLUSTER" wait --for=condition=Ready pod \
  -l app.kubernetes.io/name=warmor --timeout=300s

echo "--- checking metrics endpoint (the daemon's health signal)"
# Auto scope evaluates discovered pod cgroups, not arbitrary host execs.
# Metrics verify local startup, not kernel blocking:
#   warmor_ebpf_loader_status 1          -> eBPF programs loaded
#   warmor_policy_info{path=...wasm} 1   -> the policy actually loaded
METRICS=$(kubectl --context "kind-$CLUSTER" run metrics-check --rm -i --restart=Never \
  --image=curlimages/curl:latest --command -- \
  curl -sf "http://${RELEASE}-metrics:9090/metrics" 2>/dev/null \
  | grep -E "^warmor_(policy_info|ebpf_loader_status)" | head -3 || true)
echo "$METRICS"
echo "$METRICS" | grep -q '^warmor_policy_info{path="/etc/warmor/policy.wasm"' || {
  echo "error: policy_info metric missing - the baked-in policy did not load" >&2; exit 1; }
echo "$METRICS" | grep -q "^warmor_ebpf_loader_status 1" || {
  echo "error: ebpf_loader_status is not 1" >&2; exit 1; }

echo "--- sample daemon logs"
kubectl --context "kind-$CLUSTER" logs -c warmor \
  -l app.kubernetes.io/name=warmor --tail 3 2>/dev/null | cut -c1-140 || true

echo
echo "PASS: chart installs and the daemon runs"

# ---------------------------------------------------------------------------
# WarmorPolicy controller phase: enable the controller, apply a CR and
# verify it compiles, publishes and hot-reloads on the nodes. This is
# the test that fails when the WarmorPolicy path stops working.
# ---------------------------------------------------------------------------
CTL_TAG="warmor-controller:e2e"
CTL_IMAGE="${WARMOR_CONTROLLER_IMAGE:-}"

if [ -z "$CTL_IMAGE" ]; then
  echo "--- building controller image $CTL_TAG"
  # Shares the Go builder stage cache with the daemon build above.
  docker build -f deploy/Dockerfile --target controller -t "$CTL_TAG" "$(dirname "$0")/.."
  CTL_IMAGE="$CTL_TAG"
fi
kind load docker-image "$CTL_IMAGE" --name "$CLUSTER"

echo "--- enabling the WarmorPolicy controller"
# Helm only installs CRDs on initial install; it does not upgrade crds/.
# Apply the publication-status schema explicitly before upgrading the controller.
kubectl --context "kind-$CLUSTER" apply -f deploy/helm/warmor/crds/warmorpolicy-crd.yaml
kubectl --context "kind-$CLUSTER" wait --for=condition=Established \
  crd/warmorpolicies.warmor.io --timeout=60s
helm upgrade "$RELEASE" deploy/helm/warmor/ \
  --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
  --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
  --set image.pullPolicy=Never \
  --set controller.enabled=true \
  --set controller.image.repository="$(echo "$CTL_IMAGE" | cut -d: -f1)" \
  --set controller.image.tag="$(echo "$CTL_IMAGE" | cut -d: -f2)" \
  --set controller.image.pullPolicy=Never \
  --wait --timeout 300s

echo "--- waiting for the controller's first sync (the baked default policy)"
wait_for() { # wait_for <description> <timeout-s> <command...>
  local desc="$1" timeout="$2"; shift 2
  local deadline=$(( $(date +%s) + timeout ))
  until "$@" >/dev/null 2>&1; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "error: timed out waiting for $desc" >&2; return 1
    fi
    sleep 3
  done
}
EFFECTIVE_CM="${RELEASE}-effective-policy"
wait_for "the effective policy ConfigMap" 300 \
  kubectl "${KCTX[@]}" get configmap "$EFFECTIVE_CM"
echo "✓ ConfigMap $EFFECTIVE_CM created"

echo "--- applying a WarmorPolicy"
kubectl "${KCTX[@]}" apply -f - <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: WarmorPolicy
metadata:
  name: e2e-test
spec:
  name: e2e-test
  version: 42
  defaultAction: allow
  rules:
    - name: block-cr-marker-exec
      event: process
      conditions:
        all:
          - path: { glob: "/var/tmp/warmor-cr-*" }
      action: deny
      reason: "e2e test rule"
EOF

cr_is_published() {
  # These are publication assertions only. Applied stays Unknown until real
  # authenticated exact-digest node acknowledgements exist.
  [ "$(kubectl "${KCTX[@]}" get warmorpolicy e2e-test -o jsonpath='{.status.phase}' 2>/dev/null)" = "Published" ] &&
    [ "$(kubectl "${KCTX[@]}" get warmorpolicy e2e-test -o jsonpath='{.status.conditions[?(@.type=="Published")].status}' 2>/dev/null)" = "True" ]
}
echo "--- waiting for the CR to compile and publish (not node application)"
wait_for "WarmorPolicy e2e-test publication" 300 cr_is_published
echo "✓ WarmorPolicy e2e-test is $(kubectl "${KCTX[@]}" get warmorpolicy e2e-test -o jsonpath='{.status.phase}')"

cm_has_source() {
  kubectl "${KCTX[@]}" get configmap "$EFFECTIVE_CM" \
    -o jsonpath='{.metadata.annotations.warmor\.io/sources}' 2>/dev/null | grep -q e2e-test
}
wait_for "the effective policy to include e2e-test" 60 cm_has_source
echo "✓ effective policy sources: $(kubectl "${KCTX[@]}" get configmap "$EFFECTIVE_CM" -o jsonpath='{.metadata.annotations.warmor\.io/sources}')"

# The reload log line is informational, not gating: whether the daemon
# logs "Policy reloaded successfully" depends on kubelet mount timing —
# if the ConfigMap's new content is mounted before the daemon first
# starts cleanly, the policy may already be loaded without a reload event.
# The audit probe below observes decisions separately. The full log is
# searched because pod events on the shared kind kernel can flood it.
# Scope the log selector to the daemon pod: the bare app name also
# matches the controller pod once it is deployed, and kubectl refuses a
# multi-pod logs call without --prefix.
if kubectl "${KCTX[@]}" logs -c warmor \
  -l app.kubernetes.io/name=warmor,component=daemon \
  2>/dev/null | grep -q "Policy reloaded successfully"; then
  echo "✓ daemon hot-reloaded the WarmorPolicy from the ConfigMap"
else
  echo "ℹ no reload event logged (policy likely mounted at daemon start)"
fi

# Audit smoke: the CR denies exec of /var/tmp/warmor-cr-* — a path the baked
# default policy does not cover (it only blocks /tmp/**). The intended chain is:
# CR → compile → ConfigMap → kubelet mount → daemon reload → policy
# evaluation → would-deny. Audit mode remains enabled throughout this test.
# The deny is asserted through the warmor_events_total{action="DENY"}
# counter rather than log grepping: a busy pod can rotate logs rapidly.
# This aggregate counter can include unrelated denies; it is not authenticated
# per-node, exact-digest activation evidence or proof of successful enforcement.
# The counter is monotonic and
# survives rotation. The daemon is hostNetwork, so its metrics endpoint
# is reachable on the node IP.
# Host execution is deliberately NOT the probe: auto scope excludes it. Create
# a non-root pod AFTER startup and retry beyond the reconciliation lag.
echo "--- verifying the CR policy is audit-evaluated on a new pod"
NODE_IP=$(kubectl "${KCTX[@]}" get nodes \
  -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
deny_count() {
  curl -sf --max-time 5 "http://$NODE_IP:9090/metrics" 2>/dev/null \
    | awk '/^warmor_events_total\{action="DENY"\}/ {print $2}'
}
MARKER="/var/tmp/warmor-cr-marker-$$"
PROBE="warmor-audit-probe"
# BusyBox has no /var/tmp; UID 10001 cannot create it under root-owned /var.
# Provide a pod-local writable volume at the CR-only marker path, retaining
# non-root execution and the default policy's separate /tmp/** coverage.
kubectl "${KCTX[@]}" run "$PROBE" --image=busybox:1.37 --restart=Never \
  --overrides='{"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10001,"runAsNonRoot":true,"fsGroup":10001},"containers":[{"name":"warmor-audit-probe","image":"busybox:1.37","command":["sleep","600"],"volumeMounts":[{"name":"marker","mountPath":"/var/tmp"}]}],"volumes":[{"name":"marker","emptyDir":{}}]}}' \
  --command -- sleep 600
kubectl "${KCTX[@]}" wait --for=condition=Ready "pod/$PROBE" --timeout=120s
prepare_audit_marker() {
  # Setup is not retryable policy propagation. Surface path/permission errors
  # immediately rather than spending four minutes retrying an exec never made.
  kubectl "${KCTX[@]}" exec "$PROBE" -- sh -c 'printf "#!/bin/sh\nexit 0\n" > "$1" && chmod 755 "$1" && test -x "$1"' sh "$MARKER"
}
prepare_audit_marker
# The counter family only exists after the daemon's first deny ever, so a
# fresh daemon scraping 0 denies returns nothing — treat that as 0.
BEFORE_DENIES=$(deny_count)
BEFORE_DENIES=${BEFORE_DENIES:-0}
policy_audit_observed() {
  # Re-exec per retry: the daemon's reload lags the ConfigMap update by
  # kubelet propagation plus its 2s mtime poll, and until it lands the
  # marker exec is allowed (the default policy does not cover /var/tmp).
  kubectl "${KCTX[@]}" exec "$PROBE" -- sh -c '"$1"' sh "$MARKER" >/dev/null 2>&1 || return 1
  local now
  now=$(deny_count)
  [ -n "$now" ] && [ "$now" -gt "$BEFORE_DENIES" ]
}
if ! wait_for "the daemon to audit-evaluate the policy on the new pod" 240 policy_audit_observed; then
  echo "error: deny counter did not move (before=$BEFORE_DENIES now=$(deny_count))" >&2
  exit 1
fi
kubectl "${KCTX[@]}" delete pod "$PROBE" --wait=true
echo "✓ daemon evaluated the policy on a new non-root pod without terminating it"

echo
echo "PASS: WarmorPolicy CRs compile, publish and hot-reload"

# ---------------------------------------------------------------------------
# Validating admission webhook phase: generate a throwaway CA + TLS cert for
# the webhook Service, upgrade with failurePolicy=Fail, verify an invalid CR
# is rejected at apply time and a valid selector-bearing CR is accepted.
# ---------------------------------------------------------------------------
if command -v openssl >/dev/null 2>&1; then
  echo "--- enabling validating admission webhook"
  WEBHOOK_TLS_DIR=$(mktemp -d)
  WEBHOOK_SVC="${RELEASE}-webhook"
  WEBHOOK_NS=$(kubectl "${KCTX[@]}" config view --minify -o jsonpath='{..namespace}')
  WEBHOOK_NS=${WEBHOOK_NS:-default}
  WEBHOOK_DNS="${WEBHOOK_SVC}.${WEBHOOK_NS}.svc"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WEBHOOK_TLS_DIR/ca.key" -out "$WEBHOOK_TLS_DIR/ca.crt" \
    -subj "/CN=warmor-e2e-webhook-ca" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WEBHOOK_TLS_DIR/tls.key" -out "$WEBHOOK_TLS_DIR/tls.csr" \
    -subj "/CN=${WEBHOOK_DNS}" >/dev/null 2>&1
  cat >"$WEBHOOK_TLS_DIR/ext.cnf" <<EOF
subjectAltName=DNS:${WEBHOOK_DNS},DNS:${WEBHOOK_DNS}.cluster.local
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
  openssl x509 -req -in "$WEBHOOK_TLS_DIR/tls.csr" \
    -CA "$WEBHOOK_TLS_DIR/ca.crt" -CAkey "$WEBHOOK_TLS_DIR/ca.key" -CAcreateserial \
    -days 1 -extfile "$WEBHOOK_TLS_DIR/ext.cnf" \
    -out "$WEBHOOK_TLS_DIR/tls.crt" >/dev/null 2>&1
  kubectl "${KCTX[@]}" create secret tls "${RELEASE}-webhook-e2e-tls" \
    --cert="$WEBHOOK_TLS_DIR/tls.crt" --key="$WEBHOOK_TLS_DIR/tls.key" \
    --dry-run=client -o yaml | kubectl "${KCTX[@]}" apply -f -
  CA_BUNDLE=$(base64 <"$WEBHOOK_TLS_DIR/ca.crt" | tr -d '\n')
  rm -rf "$WEBHOOK_TLS_DIR"

  kubectl "${KCTX[@]}" apply -f deploy/helm/warmor/crds/clusterwarmorpolicy-crd.yaml
  kubectl "${KCTX[@]}" wait --for=condition=Established \
    crd/clusterwarmorpolicies.warmor.io --timeout=60s

  helm upgrade "$RELEASE" deploy/helm/warmor/ \
    --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
    --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
    --set image.pullPolicy=Never \
    --set controller.enabled=true \
    --set controller.replicas=2 \
    --set controller.leaderElection.enabled=true \
    --set controller.podDisruptionBudget.enabled=true \
    --set controller.clusterPolicies.enabled=true \
    --set controller.emitEvents=true \
    --set controller.image.repository="$(echo "$CTL_IMAGE" | cut -d: -f1)" \
    --set controller.image.tag="$(echo "$CTL_IMAGE" | cut -d: -f2)" \
    --set controller.image.pullPolicy=Never \
    --set webhook.enabled=true \
    --set webhook.failurePolicy=Fail \
    --set webhook.existingSecret="${RELEASE}-webhook-e2e-tls" \
    --set webhook.caBundle="$CA_BUNDLE" \
    --wait --timeout 300s

  echo "--- verifying HA controller PDB and both replicas Ready (standby returns 200 STANDBY)"
  kubectl "${KCTX[@]}" get poddisruptionbudget "${RELEASE}-controller" \
    -o jsonpath='{.spec.minAvailable}' | grep -qx '1' || {
      echo "error: controller PodDisruptionBudget missing or unexpected minAvailable" >&2; exit 1; }
  kubectl "${KCTX[@]}" rollout status "deployment/${RELEASE}-controller" --timeout=120s

  echo "--- checking admission webhook rejects invalid WarmorPolicy"
  if kubectl "${KCTX[@]}" apply -f - >/dev/null 2>&1 <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: WarmorPolicy
metadata:
  name: e2e-invalid
spec:
  name: e2e-invalid
  version: 1
  defaultAction: allow
  rules:
    - name: bad-condition
      event: process
      conditions:
        all:
          - bogus_field: { eq: "nope" }
      action: deny
EOF
  then
    echo "error: admission webhook accepted invalid WarmorPolicy e2e-invalid" >&2
    exit 1
  fi
  echo "✓ admission webhook rejected invalid WarmorPolicy"

  echo "--- checking admission webhook rejects invalid ClusterWarmorPolicy"
  if kubectl "${KCTX[@]}" apply -f - >/dev/null 2>&1 <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: ClusterWarmorPolicy
metadata:
  name: e2e-cluster-invalid
spec:
  name: e2e-cluster-invalid
  version: 1
  defaultAction: allow
  rules:
    - name: bad-condition
      event: process
      conditions:
        all:
          - bogus_field: { eq: "nope" }
      action: deny
EOF
  then
    echo "error: admission webhook accepted invalid ClusterWarmorPolicy e2e-cluster-invalid" >&2
    exit 1
  fi
  echo "✓ admission webhook rejected invalid ClusterWarmorPolicy"

  echo "--- checking admission webhook accepts valid selector-bearing WarmorPolicy"
  kubectl "${KCTX[@]}" apply -f - <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: WarmorPolicy
metadata:
  name: e2e-selector-pending
spec:
  name: e2e-selector-pending
  version: 1
  defaultAction: allow
  selector: {}
  rules:
    - name: allow-exec
      event: process
      conditions:
        all:
          - path: { glob: "/var/tmp/warmor-unused-*" }
      action: allow
EOF
  kubectl "${KCTX[@]}" delete warmorpolicy e2e-selector-pending --wait=true

  echo "--- verifying ClusterWarmorPolicy compiles, publishes, and emits Events"
  kubectl "${KCTX[@]}" apply -f - <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: ClusterWarmorPolicy
metadata:
  name: e2e-cluster-test
spec:
  name: e2e-cluster-test
  version: 1
  defaultAction: allow
  rules:
    - name: allow-cluster-probe
      event: process
      conditions:
        all:
          - path: { glob: "/var/tmp/warmor-cluster-*" }
      action: allow
EOF
  cwp_is_published() {
    [ "$(kubectl "${KCTX[@]}" get clusterwarmorpolicy e2e-cluster-test -o jsonpath='{.status.phase}' 2>/dev/null)" = "Published" ]
  }
  wait_for "ClusterWarmorPolicy e2e-cluster-test publication" 180 cwp_is_published
  cm_has_cwp() {
    kubectl "${KCTX[@]}" get configmap "$EFFECTIVE_CM" \
      -o jsonpath='{.metadata.annotations.warmor\.io/sources}' 2>/dev/null | grep -q 'cluster/e2e-cluster-test'
  }
  wait_for "the effective policy to include cluster/e2e-cluster-test" 60 cm_has_cwp
  cwp_event_emitted() {
    kubectl "${KCTX[@]}" get events \
      --field-selector "involvedObject.kind=ClusterWarmorPolicy,involvedObject.name=e2e-cluster-test" \
      -o name 2>/dev/null | grep -q '^event/'
  }
  wait_for "ClusterWarmorPolicy Event emission" 60 cwp_event_emitted
  echo "✓ ClusterWarmorPolicy published with effective-policy source and core/v1 Event"

  echo "--- verifying Lease leader-election failover"
  LEASE_NAME="${RELEASE}-leader"
  lease_holder() {
    kubectl "${KCTX[@]}" get lease "$LEASE_NAME" -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true
  }
  has_lease_holder() {
    [ -n "$(lease_holder)" ]
  }
  wait_for "leader Lease acquisition" 60 has_lease_holder
  OLD_LEADER=$(lease_holder)
  [ -n "$OLD_LEADER" ] || { echo "error: empty leader Lease holderIdentity" >&2; exit 1; }
  echo "✓ initial leader: $OLD_LEADER"
  kubectl "${KCTX[@]}" delete pod "$OLD_LEADER" --wait=false
  leader_changed() {
    local cur
    cur=$(lease_holder)
    [ -n "$cur" ] && [ "$cur" != "$OLD_LEADER" ]
  }
  wait_for "standby leader Lease failover" 90 leader_changed
  NEW_LEADER=$(lease_holder)
  echo "✓ failover leader: $NEW_LEADER"
  kubectl "${KCTX[@]}" rollout status "deployment/${RELEASE}-controller" --timeout=120s
  cwp_is_published || { echo "error: ClusterWarmorPolicy lost Published status after failover" >&2; exit 1; }
  kubectl "${KCTX[@]}" delete clusterwarmorpolicy e2e-cluster-test --wait=true

  echo
  echo "PASS: validating admission webhook, ClusterWarmorPolicy, emitEvents, PDB, and Lease failover"
else
  echo "ℹ openssl not found; skipping admission webhook phase"
fi

# ---------------------------------------------------------------------------
# Standalone policy server phase (server.enabled=true): uninstall the
# controller/webhook release to free host port 9090, provision mTLS/JWT
# Secrets for a separate namespace, install single-writer warmor-server with
# RWO PVC + daemon mTLS client, and verify registration and metrics.
# ---------------------------------------------------------------------------
if command -v openssl >/dev/null 2>&1; then
  echo "--- preparing server.enabled mTLS smoke test"
  SRV_TAG="warmor-server:e2e"
  SRV_IMAGE="${WARMOR_SERVER_IMAGE:-}"
  if [ -z "$SRV_IMAGE" ]; then
    echo "--- building server image $SRV_TAG"
    docker build -f deploy/Dockerfile --target server -t "$SRV_TAG" "$(dirname "$0")/.."
    SRV_IMAGE="$SRV_TAG"
  fi
  kind load docker-image "$SRV_IMAGE" --name "$CLUSTER"

  echo "--- uninstalling controller release to free host port 9090"
  helm uninstall "$RELEASE" --wait --timeout 180s

  SRV_RELEASE="warmor-srv"
  SRV_NS="warmor-server-e2e"
  SRV_SVC="${SRV_RELEASE}-server"
  SRV_DNS="${SRV_SVC}.${SRV_NS}.svc"
  NODE_NAME=$(kubectl "${KCTX[@]}" get nodes -o jsonpath='{.items[0].metadata.name}')
  SRV_TLS_DIR=$(mktemp -d)
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$SRV_TLS_DIR/ca.key" -out "$SRV_TLS_DIR/ca.crt" \
    -subj "/CN=warmor-e2e-server-ca" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$SRV_TLS_DIR/tls.key" -out "$SRV_TLS_DIR/tls.csr" \
    -subj "/CN=${SRV_DNS}" >/dev/null 2>&1
  cat >"$SRV_TLS_DIR/server.ext" <<EOF
subjectAltName=DNS:${SRV_DNS},DNS:${SRV_DNS}.cluster.local
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
  openssl x509 -req -in "$SRV_TLS_DIR/tls.csr" \
    -CA "$SRV_TLS_DIR/ca.crt" -CAkey "$SRV_TLS_DIR/ca.key" -CAcreateserial \
    -days 1 -extfile "$SRV_TLS_DIR/server.ext" \
    -out "$SRV_TLS_DIR/tls.crt" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$SRV_TLS_DIR/agent.key" -out "$SRV_TLS_DIR/agent.csr" \
    -subj "/CN=${NODE_NAME}" >/dev/null 2>&1
  cat >"$SRV_TLS_DIR/agent.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
  openssl x509 -req -in "$SRV_TLS_DIR/agent.csr" \
    -CA "$SRV_TLS_DIR/ca.crt" -CAkey "$SRV_TLS_DIR/ca.key" -CAcreateserial \
    -days 1 -extfile "$SRV_TLS_DIR/agent.ext" \
    -out "$SRV_TLS_DIR/agent.crt" >/dev/null 2>&1

  kubectl "${KCTX[@]}" create namespace "$SRV_NS"
  kubectl "${KCTX[@]}" -n "$SRV_NS" create secret generic warmor-srv-tls \
    --from-file=tls.crt="$SRV_TLS_DIR/tls.crt" \
    --from-file=tls.key="$SRV_TLS_DIR/tls.key" \
    --from-file=ca.crt="$SRV_TLS_DIR/ca.crt"
  kubectl "${KCTX[@]}" -n "$SRV_NS" create secret generic warmor-srv-agent-tls \
    --from-file=agent.crt="$SRV_TLS_DIR/agent.crt" \
    --from-file=agent.key="$SRV_TLS_DIR/agent.key" \
    --from-file=ca.crt="$SRV_TLS_DIR/ca.crt"
  JWT_SECRET=$(openssl rand -hex 32)
  kubectl "${KCTX[@]}" -n "$SRV_NS" create secret generic warmor-srv-jwt \
    --from-literal=jwt-secret="$JWT_SECRET"
  rm -rf "$SRV_TLS_DIR"

  helm install "$SRV_RELEASE" deploy/helm/warmor/ -n "$SRV_NS" \
    --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
    --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
    --set image.pullPolicy=Never \
    --set server.enabled=true \
    --set server.image.repository="$(echo "$SRV_IMAGE" | cut -d: -f1)" \
    --set server.image.tag="$(echo "$SRV_IMAGE" | cut -d: -f2)" \
    --set server.image.pullPolicy=Never \
    --set server.tlsSecretName=warmor-srv-tls \
    --set server.jwtSecretName=warmor-srv-jwt \
    --set server.agentTLSSecretName=warmor-srv-agent-tls \
    --set server.pollInterval=5s \
    --wait --timeout 300s

  echo "--- verifying server Deployment, RWO PVC, and daemon mTLS registration"
  kubectl "${KCTX[@]}" -n "$SRV_NS" rollout status "deployment/${SRV_SVC}" --timeout=120s
  pvc_bound() {
    [ "$(kubectl "${KCTX[@]}" -n "$SRV_NS" get pvc "${SRV_SVC}-state" -o jsonpath='{.status.phase}' 2>/dev/null)" = "Bound" ]
  }
  wait_for "server state PVC to bind" 60 pvc_bound
  daemon_registered() {
    curl -sf --max-time 5 "http://$NODE_IP:9090/metrics" 2>/dev/null \
      | grep -Eq '^warmor_agent_registrations_total\{status="success"\} [1-9]'
  }
  wait_for "daemon mTLS registration with warmor-server" 120 daemon_registered
  SRV_POD_IP=$(kubectl "${KCTX[@]}" -n "$SRV_NS" get pod \
    -l "app.kubernetes.io/instance=${SRV_RELEASE},component=server" \
    -o jsonpath='{.items[0].status.podIP}')
  SRV_METRICS=$(kubectl "${KCTX[@]}" -n "$SRV_NS" run server-metrics-check --rm -i --restart=Never \
    --image=curlimages/curl:latest --command -- \
    sh -c 'curl -sf --max-time 5 "$1" | grep -E "^warmor_drift_"' _ \
    "http://${SRV_POD_IP}:9091/metrics" 2>&1) || {
      echo "error: warmor-server /metrics check failed: $SRV_METRICS" >&2; exit 1; }
  echo "$SRV_METRICS"
  echo
  echo "PASS: server.enabled mTLS single-writer deployment and daemon registration"

  # -------------------------------------------------------------------------
  # Minimal capability profile phase (daemon.dropSysAdmin=true): upgrade the
  # live daemon to omit CAP_SYS_ADMIN while retaining CAP_BPF + CAP_PERFMON,
  # then verify Ready rollout, eBPF load status, policy load, and mTLS reg.
  # -------------------------------------------------------------------------
  echo "--- verifying daemon.dropSysAdmin=true (no CAP_SYS_ADMIN)"
  helm upgrade "$SRV_RELEASE" deploy/helm/warmor/ -n "$SRV_NS" \
    --reuse-values \
    --set daemon.dropSysAdmin=true \
    --wait --timeout 180s
  kubectl "${KCTX[@]}" -n "$SRV_NS" rollout status "daemonset/${SRV_RELEASE}" --timeout=120s
  DROP_CAPS=$(kubectl "${KCTX[@]}" -n "$SRV_NS" get pod \
    -l "app.kubernetes.io/instance=${SRV_RELEASE},component=daemon" \
    -o jsonpath='{.items[0].spec.containers[?(@.name=="warmor")].securityContext.capabilities.add}')
  echo "daemon capabilities.add: $DROP_CAPS"
  echo "$DROP_CAPS" | grep -q '"BPF"' || {
    echo "error: expected BPF in daemon capabilities.add: $DROP_CAPS" >&2; exit 1; }
  echo "$DROP_CAPS" | grep -q '"PERFMON"' || {
    echo "error: expected PERFMON in daemon capabilities.add: $DROP_CAPS" >&2; exit 1; }
  if echo "$DROP_CAPS" | grep -q '"SYS_ADMIN"'; then
    echo "error: SYS_ADMIN unexpectedly present when daemon.dropSysAdmin=true: $DROP_CAPS" >&2
    exit 1
  fi
  wait_for "daemon mTLS registration with daemon.dropSysAdmin=true" 120 daemon_registered
  DROP_METRICS=$(curl -sf --max-time 5 "http://$NODE_IP:9090/metrics" 2>/dev/null \
    | grep -E '^warmor_(policy_info|ebpf_loader_status)' || true)
  echo "$DROP_METRICS"
  echo "$DROP_METRICS" | grep -Eq '^warmor_policy_info\{path="/var/lib/warmor/policy\.wasm"' || {
    echo "error: policy_info metric missing with daemon.dropSysAdmin=true" >&2; exit 1; }
  echo "$DROP_METRICS" | grep -q '^warmor_ebpf_loader_status 1' || {
    echo "error: ebpf_loader_status is not 1 with daemon.dropSysAdmin=true" >&2; exit 1; }
  echo
  echo "PASS: daemon.dropSysAdmin=true runs without CAP_SYS_ADMIN"

  # -------------------------------------------------------------------------
  # Authenticated node receipts phase (controller.nodeReceipts.enabled=true):
  # uninstall warmor-srv to free host port 9090, provision a dedicated CA and
  # TLS cert for the receipts Service, install warmor-rcp with the node roster,
  # apply a WarmorPolicy, and verify Active / Applied=True / Ready=True with
  # nodesApplied=1 and non-empty receiptExpiresAt. (Self-report, NOT attestation.)
  # -------------------------------------------------------------------------
  echo "--- uninstalling server release to free host port 9090"
  helm uninstall "$SRV_RELEASE" -n "$SRV_NS" --wait --timeout 180s

  RCP_RELEASE="warmor-rcp"
  RCP_NS="warmor-receipts-e2e"
  RCP_SVC="${RCP_RELEASE}-controller-receipts"
  RCP_DNS="${RCP_SVC}.${RCP_NS}.svc"
  RCP_TLS_DIR=$(mktemp -d)
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$RCP_TLS_DIR/ca.key" -out "$RCP_TLS_DIR/ca.crt" \
    -subj "/CN=warmor-e2e-receipts-ca" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$RCP_TLS_DIR/tls.key" -out "$RCP_TLS_DIR/tls.csr" \
    -subj "/CN=${RCP_DNS}" >/dev/null 2>&1
  cat >"$RCP_TLS_DIR/server.ext" <<EOF
subjectAltName=DNS:${RCP_DNS},DNS:${RCP_DNS}.cluster.local
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
  openssl x509 -req -in "$RCP_TLS_DIR/tls.csr" \
    -CA "$RCP_TLS_DIR/ca.crt" -CAkey "$RCP_TLS_DIR/ca.key" -CAcreateserial \
    -days 1 -extfile "$RCP_TLS_DIR/server.ext" \
    -out "$RCP_TLS_DIR/tls.crt" >/dev/null 2>&1

  kubectl "${KCTX[@]}" create namespace "$RCP_NS"
  kubectl "${KCTX[@]}" -n "$RCP_NS" create secret tls warmor-rcp-tls \
    --cert="$RCP_TLS_DIR/tls.crt" --key="$RCP_TLS_DIR/tls.key"
  kubectl "${KCTX[@]}" -n "$RCP_NS" create configmap warmor-rcp-ca \
    --from-file=ca.crt="$RCP_TLS_DIR/ca.crt"
  rm -rf "$RCP_TLS_DIR"

  echo "--- installing warmor-rcp with controller.nodeReceipts.enabled=true"
  helm install "$RCP_RELEASE" deploy/helm/warmor/ -n "$RCP_NS" \
    --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
    --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
    --set image.pullPolicy=Never \
    --set controller.enabled=true \
    --set controller.image.repository="$(echo "$CTL_IMAGE" | cut -d: -f1)" \
    --set controller.image.tag="$(echo "$CTL_IMAGE" | cut -d: -f2)" \
    --set controller.image.pullPolicy=Never \
    --set controller.replicas=1 \
    --set controller.clusterPolicies.enabled=false \
    --set controller.nodeReceipts.enabled=true \
    --set controller.nodeReceipts.audience=warmor-node-receipts.e2e.internal \
    --set controller.nodeReceipts.tlsSecretName=warmor-rcp-tls \
    --set controller.nodeReceipts.caConfigMapName=warmor-rcp-ca \
    --set-json "controller.nodeReceipts.requiredNodes=[\"${NODE_NAME}\"]" \
    --set controller.nodeReceipts.maxAge=1m \
    --wait --timeout 300s
  kubectl "${KCTX[@]}" -n "$RCP_NS" rollout status "deployment/${RCP_RELEASE}-controller" --timeout=120s
  kubectl "${KCTX[@]}" -n "$RCP_NS" rollout status "daemonset/${RCP_RELEASE}" --timeout=120s

  echo "--- applying WarmorPolicy e2e-receipt-test"
  kubectl "${KCTX[@]}" -n "$RCP_NS" apply -f - <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: WarmorPolicy
metadata:
  name: e2e-receipt-test
spec:
  name: e2e-receipt-test
  version: 1
  defaultAction: allow
  rules:
    - name: block-receipt-marker-exec
      event: process
      conditions:
        all:
          - path: { glob: "/var/tmp/warmor-rcp-*" }
      action: deny
      reason: "e2e receipt test rule"
EOF

  cr_is_active_with_receipt() {
    [ "$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.phase}' 2>/dev/null)" = "Active" ] &&
      [ "$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.nodesApplied}' 2>/dev/null)" = "1" ] &&
      [ "$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.conditions[?(@.type=="Applied")].status}' 2>/dev/null)" = "True" ] &&
      [ "$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = "True" ] &&
      [ -n "$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.receiptExpiresAt}' 2>/dev/null)" ]
  }
  echo "--- waiting for WarmorPolicy e2e-receipt-test to reach Active via authenticated node receipt"
  wait_for "WarmorPolicy e2e-receipt-test Active receipt status" 300 cr_is_active_with_receipt
  echo "✓ e2e-receipt-test status: phase=$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.phase}') nodesApplied=$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.nodesApplied}') receiptExpiresAt=$(kubectl "${KCTX[@]}" -n "$RCP_NS" get warmorpolicy e2e-receipt-test -o jsonpath='{.status.receiptExpiresAt}')"
  echo
  echo "PASS: controller.nodeReceipts.enabled=true reaches Active with fresh authenticated receipt"

  # -------------------------------------------------------------------------
  # Signed controller publication phase (controller.signedPublication.enabled=true):
  # uninstall warmor-rcp to free host port 9090, generate an Ed25519 keypair
  # and trust.json, provision separate controller/daemon hostPath directories
  # on the kind node, explicitly enroll both stores at floor 1, install
  # warmor-sig, apply a WarmorPolicy, and verify Published + signed envelope +
  # daemon cold-start verification and metrics.
  # -------------------------------------------------------------------------
  echo "--- uninstalling receipts release to free host port 9090"
  helm uninstall "$RCP_RELEASE" -n "$RCP_NS" --wait --timeout 180s

  SIG_RELEASE="warmor-sig"
  SIG_NS="warmor-signed-e2e"
  SIG_CM="${SIG_RELEASE}-signed-policy"
  SIG_INSTALL_ID="e2e-signed-install"
  SIG_KEY_ID="e2e-key-1"
  SIG_ERA="e2e-era-1"
  SIG_CTL_PATH="/var/lib/warmor-e2e-signed-ctl"
  SIG_DM_PATH="/var/lib/warmor-e2e-signed-dm"
  SIG_DIR=$(mktemp -d)
  openssl genpkey -algorithm ED25519 -out "$SIG_DIR/private-key.pem" >/dev/null 2>&1
  chmod 0600 "$SIG_DIR/private-key.pem"
  SIG_PUB_B64=$(openssl pkey -in "$SIG_DIR/private-key.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 | base64 | tr -d '\n')
  cat >"$SIG_DIR/trust.json" <<EOF
{"version":1,"target":{"installationID":"${SIG_INSTALL_ID}","namespace":"${SIG_NS}","name":"${SIG_CM}","watchNamespace":"${SIG_NS}"},"era":"${SIG_ERA}","revision":1,"keys":{"${SIG_KEY_ID}":"${SIG_PUB_B64}"}}
EOF

  kubectl "${KCTX[@]}" create namespace "$SIG_NS"
  kubectl "${KCTX[@]}" -n "$SIG_NS" create secret generic warmor-sig-signing-key \
    --from-file=private-key.pem="$SIG_DIR/private-key.pem"

  docker exec "${CLUSTER}-control-plane" sh -c "
    rm -rf '${SIG_CTL_PATH}' '${SIG_DM_PATH}' &&
    mkdir -p '${SIG_CTL_PATH}/ledger' '${SIG_DM_PATH}/state' &&
    chmod 0700 '${SIG_CTL_PATH}/ledger' '${SIG_DM_PATH}/state'
  "
  docker cp "$SIG_DIR/trust.json" "${CLUSTER}-control-plane:${SIG_CTL_PATH}/trust.json"
  docker cp "$SIG_DIR/trust.json" "${CLUSTER}-control-plane:${SIG_DM_PATH}/trust.json"
  docker exec "${CLUSTER}-control-plane" sh -c "
    chown -R 1000:1000 '${SIG_CTL_PATH}' &&
    chmod 0644 '${SIG_CTL_PATH}/trust.json' &&
    chown -R 0:0 '${SIG_DM_PATH}' &&
    chmod 0644 '${SIG_DM_PATH}/trust.json'
  "
  rm -rf "$SIG_DIR"

  echo "--- enrolling controller publication ledger (UID 1000, floor 1)"
  kubectl "${KCTX[@]}" -n "$SIG_NS" run enroll-ctl --restart=Never \
    --image="$CTL_IMAGE" \
    --overrides="{
      \"spec\": {
        \"securityContext\": {\"runAsNonRoot\": true, \"runAsUser\": 1000, \"fsGroup\": 1000},
        \"containers\": [{
          \"name\": \"enroll-ctl\",
          \"image\": \"${CTL_IMAGE}\",
          \"imagePullPolicy\": \"Never\",
          \"args\": [
            \"--configmap-name=${SIG_CM}\",
            \"--configmap-namespace=${SIG_NS}\",
            \"--publication-installation=${SIG_INSTALL_ID}\",
            \"--publication-trust=/var/lib/warmor-publication/trust.json\",
            \"--publication-ledger=/var/lib/warmor-publication/ledger\",
            \"--publication-enroll=1\"
          ],
          \"volumeMounts\": [{\"name\": \"pub\", \"mountPath\": \"/var/lib/warmor-publication\"}]
        }],
        \"volumes\": [{\"name\": \"pub\", \"hostPath\": {\"path\": \"${SIG_CTL_PATH}\", \"type\": \"Directory\"}}]
      }
    }"
  kubectl "${KCTX[@]}" -n "$SIG_NS" wait --for=jsonpath='{.status.phase}'=Succeeded pod/enroll-ctl --timeout=120s
  kubectl "${KCTX[@]}" -n "$SIG_NS" logs pod/enroll-ctl | grep -q "Controller publication ledger enrolled" || {
    echo "error: enroll-ctl did not log enrollment confirmation" >&2; exit 1; }
  kubectl "${KCTX[@]}" -n "$SIG_NS" delete pod/enroll-ctl --ignore-not-found

  echo "--- enrolling daemon publication checkpoint store (UID 0, floor 1)"
  kubectl "${KCTX[@]}" -n "$SIG_NS" run enroll-dm --restart=Never \
    --image="$IMAGE" \
    --overrides="{
      \"spec\": {
        \"securityContext\": {\"runAsUser\": 0},
        \"containers\": [{
          \"name\": \"enroll-dm\",
          \"image\": \"${IMAGE}\",
          \"imagePullPolicy\": \"Never\",
          \"args\": [
            \"--controller-publication-trust=/var/lib/warmor-publication/trust.json\",
            \"--controller-publication-state=/var/lib/warmor-publication/state\",
            \"--controller-publication-installation=${SIG_INSTALL_ID}\",
            \"--controller-publication-namespace=${SIG_NS}\",
            \"--controller-publication-name=${SIG_CM}\",
            \"--controller-publication-watch-namespace=${SIG_NS}\",
            \"--controller-publication-enroll=1\"
          ],
          \"volumeMounts\": [{\"name\": \"pub\", \"mountPath\": \"/var/lib/warmor-publication\"}]
        }],
        \"volumes\": [{\"name\": \"pub\", \"hostPath\": {\"path\": \"${SIG_DM_PATH}\", \"type\": \"Directory\"}}]
      }
    }"
  kubectl "${KCTX[@]}" -n "$SIG_NS" wait --for=jsonpath='{.status.phase}'=Succeeded pod/enroll-dm --timeout=120s
  kubectl "${KCTX[@]}" -n "$SIG_NS" logs pod/enroll-dm | grep -q "Signed controller checkpoint enrolled" || {
    echo "error: enroll-dm did not log enrollment confirmation" >&2; exit 1; }
  kubectl "${KCTX[@]}" -n "$SIG_NS" delete pod/enroll-dm --ignore-not-found

  echo "--- installing warmor-sig with controller.signedPublication.enabled=true"
  helm install "$SIG_RELEASE" deploy/helm/warmor/ -n "$SIG_NS" \
    --set image.repository="$(echo "$IMAGE" | cut -d: -f1)" \
    --set image.tag="$(echo "$IMAGE" | cut -d: -f2)" \
    --set image.pullPolicy=Never \
    --set controller.enabled=true \
    --set controller.image.repository="$(echo "$CTL_IMAGE" | cut -d: -f1)" \
    --set controller.image.tag="$(echo "$CTL_IMAGE" | cut -d: -f2)" \
    --set controller.image.pullPolicy=Never \
    --set controller.replicas=1 \
    --set controller.clusterPolicies.enabled=false \
    --set controller.signedPublication.enabled=true \
    --set controller.signedPublication.installationID="$SIG_INSTALL_ID" \
    --set controller.signedPublication.keyID="$SIG_KEY_ID" \
    --set controller.signedPublication.signingSecretName=warmor-sig-signing-key \
    --set controller.signedPublication.controllerNode="$NODE_NAME" \
    --set controller.signedPublication.controllerHostPath="$SIG_CTL_PATH" \
    --set controller.signedPublication.daemonHostPath="$SIG_DM_PATH" \
    --wait --timeout 300s
  kubectl "${KCTX[@]}" -n "$SIG_NS" rollout status "deployment/${SIG_RELEASE}-controller" --timeout=120s
  kubectl "${KCTX[@]}" -n "$SIG_NS" rollout status "daemonset/${SIG_RELEASE}" --timeout=120s

  echo "--- applying WarmorPolicy e2e-signed-test"
  kubectl "${KCTX[@]}" -n "$SIG_NS" apply -f - <<'EOF'
apiVersion: warmor.io/v1alpha1
kind: WarmorPolicy
metadata:
  name: e2e-signed-test
spec:
  name: e2e-signed-test
  version: 1
  defaultAction: allow
  rules:
    - name: block-signed-marker-exec
      event: process
      conditions:
        all:
          - path: { glob: "/var/tmp/warmor-sig-*" }
      action: deny
      reason: "e2e signed publication test rule"
EOF

  signed_cr_published() {
    [ "$(kubectl "${KCTX[@]}" -n "$SIG_NS" get warmorpolicy e2e-signed-test -o jsonpath='{.status.phase}' 2>/dev/null)" = "Published" ] &&
      [ "$(kubectl "${KCTX[@]}" -n "$SIG_NS" get warmorpolicy e2e-signed-test -o jsonpath='{.status.conditions[?(@.type=="Published")].status}' 2>/dev/null)" = "True" ] &&
      kubectl "${KCTX[@]}" -n "$SIG_NS" get configmap "$SIG_CM" -o jsonpath='{.metadata.annotations.warmor\.io/sources}' 2>/dev/null | grep -q e2e-signed-test &&
      kubectl "${KCTX[@]}" -n "$SIG_NS" get configmap "$SIG_CM" -o jsonpath='{.data.signed-publication\.json}' 2>/dev/null | grep -q "$SIG_KEY_ID"
  }
  echo "--- waiting for WarmorPolicy e2e-signed-test signed publication"
  wait_for "WarmorPolicy e2e-signed-test signed publication" 300 signed_cr_published
  SIG_METRICS=$(curl -sf --max-time 5 "http://$NODE_IP:9090/metrics" 2>/dev/null \
    | grep -E '^warmor_ebpf_loader_status' || true)
  echo "$SIG_METRICS"
  echo "$SIG_METRICS" | grep -q '^warmor_ebpf_loader_status 1' || {
    echo "error: ebpf_loader_status is not 1 with controller.signedPublication.enabled=true" >&2; exit 1; }
  echo
  echo "PASS: controller.signedPublication.enabled=true enrolls, signs, publishes, and verifies"
else
  echo "ℹ openssl not found; skipping server.enabled, dropSysAdmin, nodeReceipts, and signedPublication smoke phases"
fi
