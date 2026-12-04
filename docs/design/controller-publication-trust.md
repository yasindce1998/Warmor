# Controller publication trust and recovery design

**Proposed.** The controller still serves unsigned policy through a mutable
ConfigMap. The qualified same-cluster [SQLite restore](authenticated-node-receipts.md#local-k3s-sqlite-recovery-2026-12-03)
preserves that publication's epoch. Pod-bound receipts authenticate self-reports;
they do not authorize publications. This design leaves all selectors `Pending`.

## Sign the publication, not just the WASM

Add an opt-in signed mode for node-wide controller policies. The trust root is
an operator-managed, release-specific public key set and a stable installation
identity provisioned independently of the publication. The installation ID must
be unique across independently administered installations, including clusters
that happen to use the same namespace and release name. The signing private key
is available only to the controller, using a separate read-only Secret mount or
an external signing service. It must not appear in CLI arguments, the ConfigMap,
the daemon, or logs. Anyone who can change the signer, the trust configuration,
or the inputs the signer accepts is inside the corresponding trust boundary.

Define a versioned, size-bounded signing envelope with an Ed25519 domain tag
distinct from detached WASM, OCI and fleet assignment signatures. Sign one exact
payload; reject malformed envelopes, unsupported versions, unknown key IDs and
ambiguous fields. Bind at least:

- installation ID, publication namespace/name, controller watch scope, key ID,
  and a durable publication sequence in an operator-authorized recovery era;
- publication epoch, effective revision, exact WASM digest, compiler and ABI,
  and the posture for which the artifact is authorized;
- accepted-source snapshot digest and accepted namespace/name/UID/generation set,
  including an explicit empty set for the baked default policy.

Commit the signed envelope, WASM and accepted-source snapshot together. A
signature authenticates exact content, but does not make a mutable ConfigMap
immutable. Treat each signed revision as immutable; replacing a payload or
signer produces a new revision, with the ConfigMap acting as a delivery channel.
Authenticated checksums must cover the actual bytes. The controller verifies a
previously signed accepted-source snapshot before reusing it after an invalid
edit or restart, so an editor with only ConfigMap write access cannot get a
substituted snapshot re-signed. Likewise, artifact cache reuse must be verified
against authenticated metadata or the controller must rebuild from validated
sources. A failed verification cannot switch back to unsigned acceptance.

The daemon reads the signed envelope and WASM from one pinned projection
generation directory. The accepted-source journal stays controller-side; its
digest and source summary are authenticated in the envelope. The reader imposes
byte limits before decode and checks the digest of the same WASM bytes passed
to activation. Verification happens before evaluator or
kernel changes, for both startup and reload. A rejected update retains the
last committed policy; startup without an admissible publication or trusted
local last-known-good state is unready. A watcher retry must not advance any
checkpoint. Ordinary detached WASM signatures (`--verify-key`) only authorize
those bytes and are not a substitute for the signed-publication mode.

Receipt mode must report the exact verified and committed publication
identity, including for changed metadata with byte-identical WASM. Extend the
committed evaluator identity used by receipt reporting; do not infer an epoch
from a second read of mounted metadata or from the controller's challenge.
Authentication, expiry and roster checks still apply, and a signed activation
receipt remains a self-report.

## Replay, key rotation, and restore

A random epoch prevents stale receipt reuse, but is not an ordering guarantee.
Reject lower sequences in the current era and a different payload at an already
accepted sequence. Persist a node-local checkpoint tied to installation and
trust era, outside the ConfigMap and the controller datastore's restore domain.
Provision a trusted minimum checkpoint at enrollment; without it, a new node
cannot distinguish an old valid signature from the latest publication. Test
the checkpoint and evaluator/kernel commit protocol across crashes before
advertising replay protection. Loss of the checkpoint requires trusted
re-enrollment, not silent reset.

Rotation is coordinated: distribute a trust set containing old and new keys,
reconcile to a publication signed by the new key with a new sequence/epoch,
confirm activation on the required roster, then retire the old key. Deny old
trust configuration after retirement using an operator-owned monotonic trust
revision. Emergency revocation needs independent trust distribution and a
defined unready state; relying on the suspect signer for that operation would
defeat revocation. An unsigned-to-signed migration must validate and publish
from authoritative inputs or import an independently approved baseline before
enabling verification on nodes. It must not bless the unsigned journal by
signing its contents on first read.

Backup rollback can put controller sequence and live node checkpoints out of
sync. Do not clear checkpoints, admit old signatures, or weaken receipt expiry
to make restore succeed. Either publish at a proven higher sequence from the
current era, or have the operator authorize a new era via the independent trust
channel. Then republish approved content and require fresh node outcomes under
the new identity. The existing unsigned ConfigMap and SQLite recovery procedures
do not qualify this signed transition.

## Writer continuity

Keep the single `Recreate` writer until handover has a publication fence.
A separate Kubernetes Lease can coordinate candidates but cannot on its own
prevent a stale holder's ConfigMap write. Any future handover must advance a
writer fence using the publication object's own compare-and-swap (or use a
transactional store). A stale reconcile may not refresh its write precondition
without reacquiring authority and re-reading inputs. Status remains advisory;
only the committed publication is acceptance history. Qualify abrupt writer
loss, delayed requests, process pause past lease expiry, duplicate candidates,
and datastore recovery before changing the replica strategy.

## Acceptance evidence

- Unit and fake-API tests: cross-installation replay, digest/metadata mutation,
  unsigned downgrade, a swapped projection, same-sequence conflict, key
  rotation/revocation, restart during commit, and stale-writer rejection.
- Disposable multi-node cluster: staged rotation, trusted bootstrap on a new
  node during a rollout, recovery after writer and datastore failure, independent
  nonroot outcomes, and fresh exact-publication receipts. Exercise controller
  and daemon rollback/upgrade, including refusal of versions that cannot verify
  the configured signing mode.
- Keep signed fleet assignments and workload selector isolation on their own
  acceptance paths; a node-wide controller signature establishes neither.
