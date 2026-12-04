# Signed controller publication v1

This package implements the wire and file-read boundary only. The controller,
daemon, and Helm chart do not use it yet. It neither persists checkpoints nor
installs a policy.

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
checkpoint; the activation path must serialize commit with trust changes and
persist recovery state independently of the controller datastore.
