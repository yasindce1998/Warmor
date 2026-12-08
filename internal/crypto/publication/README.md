# Signed controller publication v1

The Linux daemon and controller have an opt-in node-wide audit path for this
wire format. See the [chart provisioning notes](../../../docs/design/controller-publication-trust.md#experimental-linux-audit-deployment).

The wire is exactly the compact JSON emitted by `Sign`, with no trailing
newline. The Ed25519 signature covers `warmor/controller-publication/ed25519/v1`
followed by a zero byte and the exact compact `publication` object. The
publication ID is SHA-256 of the complete canonical envelope, including its
signature. Fields and source order
are fixed by the v1 encoding. An explicit empty `sources` array denotes no
accepted CRs. A target and recovery era are configured independently of keys
and publications; every verification also requires a nonzero enrollment floor
or a previously committed checkpoint for that target and era.

The controller uses `Verify` to check both the WASM and the accepted-source
journal before considering them for reuse. It must still validate policy specs
and check compiler/ABI/posture claims against actual configuration and artifact
metadata. Daemons use `ReadProjection` on Linux to pin one Kubernetes volume
generation and verify the WASM bytes it returns. The journal itself is not
projected to the daemon. A verification result only provides a candidate
checkpoint. On Linux, `LoadTrustRevision` reads an independently managed regular
JSON file with `version: 1`, `target`, `era`, a positive `revision`, and `keys`
(a map from key ID to base64-encoded raw Ed25519 public key). Use atomic rename
to replace this file. An explicit empty `keys` object revokes all signers.

The operator explicitly enrolls the store at an independently supplied sequence
floor. The store atomically persists the signed envelope, exact WASM, checkpoint,
and trust revision in one record on private local storage outside the controller
datastore's restore domain. `Recover` re-verifies the stored bytes under the
installed trust revision without reading the projection. Missing state, stale
or conflicting trust, and uncertain durability fail closed. Era changes require
a separate operator recovery protocol. Activation callers must prepare and check
runtime compatibility before committing, serialize trust changes with activation,
and report the new identity only after live activation succeeds. Local recovery
tests inject file and directory sync errors; they do not cover VM power loss or
kernel/evaluator continuity.

Writers use `Reserve` to retain all three verified payloads in a version-2
record. `RecoverReservation` checks the exact retained journal, or verifies
independently saved journal bytes for a legacy version-1 record. Daemons use
`Commit` and keep their journal-free version-1 checkpoints.

## Daemon enrollment and audit activation

Use an operator-managed trust file in a trusted local directory. Trust writers
must acquire an exclusive `flock` on the stable `<trust-file>.lock` before
atomically replacing the file. Never rename or remove the lock file; the daemon
takes the same lock while installing trust and preparing or committing an
activation. The expected installation, ConfigMap namespace/name and watch scope
come from independently provisioned daemon arguments.

Provision an existing mode-0700 checkpoint directory. Under the same identity
that will run the daemon, use `--controller-publication-enroll=N` with the
`--controller-publication-{trust,state,installation,namespace,name}` arguments
and, for namespaced watches, `--controller-publication-watch-namespace`. Obtain
`N` independently from the operator. Enrollment exits without starting capture
and refuses existing state. To run, omit `--controller-publication-enroll` and
add `--audit` and `--controller-publication-dir` pointing to the root of a
ConfigMap projection containing only `signed-publication.json` and `policy.wasm`.
Signed receipt clients derive their manifest from the committed evaluator rather
than `--receipt-manifest`. They still require the pod-bound token and receipt CA.

Restart recovers the exact local commit when available and re-verifies it with
current trust. Projection errors keep the last authorized audit evaluator.
Invalid trust, revocation without an admissible replacement, and uncertain
commit durability withdraw readiness by stopping the daemon. Audit activation
does not qualify enforcement continuity or workload selector routing.

## Local K3s projection evidence

On two separate Ubuntu 24.04.5 AMD64 VMs running K3s `v1.35.1+k3s1`, nonroot
probe Pods built against `b6c070adbf02aa592e4fae9d58f61312157f808a` verified an
actual ConfigMap volume. Both accepted sequence 1, rejected mutated WASM,
accepted identical WASM signed at sequence 2 by a new key, and rejected sequence
1 with either a sequence-2 floor or the old key omitted. Each invocation used a
supplied floor and public key set. This drill covered the projection reader;
checkpoint storage, evaluator activation, receipts, and isolation were outside
its scope. The probe namespace was removed. Log SHA-256:
`a6987291a5a25671c80014f1ac8bc8db70061dceb524c9cc7b8b3a0fb06a93c1`.
