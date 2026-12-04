# Signed controller publication v1

This package implements the wire format, file reads, and a Linux checkpoint
store. The controller, daemon, and Helm chart do not use it yet.

The wire is exactly the compact JSON emitted by `Sign`, with no trailing
newline. The Ed25519 signature covers `warmor/controller-publication/ed25519/v1`
followed by a zero byte and the exact compact `publication` object. The
publication ID is SHA-256 of that signature input. Fields and source order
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
floor. The store persists the exact committed publication and the trust revision
in one record on private local storage outside the controller datastore's restore
domain. Missing state, stale or conflicting trust, and uncertain durability fail
closed. Era changes require a separate operator recovery protocol. Before using
the store in an activation path, make the exact candidate recoverable and
serialize evaluator changes with trust installation and checkpoint commit.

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
