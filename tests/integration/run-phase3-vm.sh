#!/usr/bin/env bash
# Strict, non-skippable Phase 3.1/3.2/3.3 real BPF-LSM VM acceptance suite.
# Exercises real agentstore.Store, real publication.CheckpointStore, real
# standalone warmor-policy-host, and real Linux PolicyGenerations pointer flips
# + exec EPERM checks inside a disposable vimto VM. Keeps all production
# signed-mode refusal guards intact and asserts they remain enforced.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

required_tests() {
  cat <<'TESTS'
TestPhase3VM_Requirements
TestPhase3VM_SignedAssignmentGenerations
TestPhase3VM_ControllerPublicationGenerations
TestPhase3VM_SupervisedSignedAssignment
TESTS
}

check_log() {
  local log="$1" test
  [ -s "$log" ] || { echo 'error: missing/empty Phase 3 VM log' >&2; return 1; }
  if grep -Eq -- '(^|[[:space:]])--- (SKIP|FAIL):|^FAIL([[:space:]]|$)|panic:|\[no tests to run\]' "$log"; then
    echo 'error: skipped/failed/mis-selected Phase 3 VM fixture' >&2
    return 1
  fi
  while IFS= read -r test; do
    if [ "$(grep -Ec -- "^--- PASS: ${test} \([0-9.]+s\)$" "$log" || true)" != 1 ]; then
      echo "error: expected exactly one non-skipped PASS: $test" >&2
      return 1
    fi
  done < <(required_tests)
  for sub in legacy atomic; do
    if [ "$(grep -Ec -- "^    --- PASS: TestPhase3VM_SupervisedSignedAssignment/${sub} \([0-9.]+s\)$" "$log" || true)" != 1 ]; then
      echo "error: expected exactly one non-skipped PASS for subtest: ${sub}" >&2
      return 1
    fi
  done
  grep -qx 'PASS' "$log" || { echo 'error: missing final VM test PASS' >&2; return 1; }
}

usage() {
  echo 'Usage: tests/integration/run-phase3-vm.sh [--build-only | --list-tests | --check-log FILE]'
  echo 'Full run requires KERNEL=/absolute/vmlinuz EXPECT_KERNEL_MINOR=6.1 (or 6.18) and vimto/QEMU.'
}

BUILD_ONLY=false
case "${1:-}" in
  --help|-h) [ "$#" -eq 1 ] || exit 2; usage; exit 0 ;;
  --list-tests) [ "$#" -eq 1 ] || exit 2; required_tests; exit 0 ;;
  --check-log) [ "$#" -eq 2 ] || exit 2; check_log "$2"; exit ;;
  --build-only) [ "$#" -eq 1 ] || exit 2; BUILD_ONLY=true ;;
  '') [ "$#" -eq 0 ] || exit 2 ;;
  *) usage >&2; exit 2 ;;
esac

for tool in go cargo rustup sha256sum; do command -v "$tool" >/dev/null; done
VIMTO="${VIMTO:-$(go env GOPATH)/bin/vimto}"
if ! "$BUILD_ONLY"; then
  case "${EXPECT_KERNEL_MINOR:-}" in 6.1|6.18) ;; *) echo 'require EXPECT_KERNEL_MINOR=6.1 or 6.18' >&2; exit 2 ;; esac
  case "${KERNEL:-}" in /*) [ -f "$KERNEL" ] || exit 2 ;; *) echo 'require absolute built KERNEL' >&2; exit 2 ;; esac
  [ -x "$VIMTO" ] || { echo 'error: install lmb.io/vimto@v0.4.0' >&2; exit 1; }
  command -v qemu-system-x86_64 >/dev/null
  command -v timeout >/dev/null
fi

mkdir -p tests/integration/artifacts
ARTIFACTS="$(mktemp -d "$ROOT/tests/integration/artifacts/phase3-vm.XXXXXX")"
chmod 0755 "$ARTIFACTS"
echo "Phase 3 VM artifacts: $ARTIFACTS"

export CGO_ENABLED=0
go build -o "$ARTIFACTS/warmor-policy-host" ./cmd/warmor-policy-host
POLICY_HOST_SHA256="$(sha256sum "$ARTIFACTS/warmor-policy-host" | awk '{print $1}')"
printf '%s\n' "$POLICY_HOST_SHA256" > "$ARTIFACTS/POLICY_HOST_SHA256"
go test -c -tags integration -o "$ARTIFACTS/phase3.test" ./internal/enforcer
WARMOR_PHASE3_PREPARE=1 WARMOR_PHASE3_ARTIFACTS="$ARTIFACTS" \
  "$ARTIFACTS/phase3.test" -test.v -test.run '^TestPreparePhase3VMArtifacts$' | tee "$ARTIFACTS/build.log"
required_tests > "$ARTIFACTS/required-tests.txt"
{
  git rev-parse HEAD
  git status --short
  go version
  rustc --version
  echo 'WARMOR_PHASE3_VM=1 WARMOR_REQUIRE_BPF_LSM=1'
  echo "kernel=${KERNEL:-not-run} minor=${EXPECT_KERNEL_MINOR:-not-run}"
} > "$ARTIFACTS/build-info.txt"
sha256sum "$ARTIFACTS/phase3.test" "$ARTIFACTS/warmor-policy-host" \
  "$ARTIFACTS/required-tests.txt" "$ARTIFACTS/"*.wasm "$ARTIFACTS/"*.yaml \
  "$ROOT"/internal/ebpf/*_bpf*.o "$ROOT"/internal/ebpf/*_bpf*.go \
  "$ROOT"/bpf/*.bpf.c "$ROOT"/bpf/*.h > "$ARTIFACTS/SHA256SUMS"
if [ -n "${KERNEL:-}" ] && [ -f "$KERNEL" ]; then
  sha256sum "$KERNEL" >> "$ARTIFACTS/SHA256SUMS"
fi
if "$BUILD_ONLY"; then
  echo 'BUILD ONLY: no VM or runtime Phase 3 acceptance proof.'
  exit 0
fi

selection="^($(required_tests | paste -sd '|' -))$"
WARMOR_PHASE3_VM=1 WARMOR_REQUIRE_BPF_LSM=1 \
WARMOR_EXPECT_KERNEL_MINOR="$EXPECT_KERNEL_MINOR" \
WARMOR_PHASE3_ARTIFACTS="$ARTIFACTS" \
WARMOR_PHASE3_POLICY_HOST="$ARTIFACTS/warmor-policy-host" \
WARMOR_PHASE3_POLICY_HOST_SHA256="$POLICY_HOST_SHA256" \
  bash tests/integration/run-vm.sh phase3-vm "$ARTIFACTS" \
  "$VIMTO" -kernel "$KERNEL" exec -- "$ARTIFACTS/phase3.test" \
  -test.v -test.count=1 -test.timeout=240s -test.run "$selection"
check_log "$ARTIFACTS/phase3-vm.log"
echo 'Strict non-skipped Phase 3.1/3.2/3.3 BPF-LSM VM acceptance passed (refusal guards intact).'
