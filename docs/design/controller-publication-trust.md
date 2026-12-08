# Controller publication trust and recovery design

**Default mode remains unsigned.** The qualified same-cluster [SQLite restore](authenticated-node-receipts.md#local-k3s-sqlite-recovery-2026-12-03)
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

An authorized era transition needs its own durable record and operator action.
Bind it to the exact installation and target, the previous era and trust mark,
and the new era, minimum sequence, and approved trust revision. The publication
signing key alone must not authorize a transition. Persist the retirement of the
previous era outside Kubernetes along with the new floor. Require each writer
and daemon to reject a transition for a different local predecessor or a
previously retired era; an absent checkpoint is a separate enrollment case.
Reinstate readiness only after the new publication commits locally, then require
fresh receipts for that publication. In a staged transition, a node that has
not installed the new era must not count toward the new era's quorum. No era
transition command is implemented.

## Writer continuity

Keep a single pinned `Recreate` writer, including during planned handover.
A separate Kubernetes Lease can coordinate candidates but cannot on its own
prevent a stale holder's ConfigMap write. Any future handover must advance a
writer fence using the publication object's own compare-and-swap (or use a
transactional store). A stale reconcile may not refresh its write precondition
without reacquiring authority and re-reading inputs. Status remains advisory;
only the committed publication is acceptance history. Qualify abrupt writer
loss, delayed requests, process pause past lease expiry, duplicate candidates,
and datastore recovery before changing the replica strategy.

### Local K3s writer exclusion on one host

With the `c4b0677` images and the original signed writer running, a separate
controller Pod with the same binary, service account, and host ledger mount
started on the pinned host. It exited with a checkpoint directory lock error.
The ConfigMap stayed unchanged during the attempt and the original writer
kept its Pod UID. That writer then advanced sequence 2 to 3 for a new audit
edit and regained two fresh receipts. The fixture and its host state were
removed. Log SHA-256:
`75caefe0ed4e65d30ecf6b6b42b68e940fbcb5af26b4e6538737cdc833b2a451`.

This exercises local exclusion on one shared ledger. The cross-host drill below
uses a separate ledger on each host.

### Experimental controlled writer handover

The optional fence is for a planned handover with an available source ledger.
Give each assignment a unique operator-provisioned writer identity. Mark the
existing publication ConfigMap with `warmor.io/publication-writer` and set
`controller.signedPublication.writerIdentity` and `configMapUID` to the approved
assignment and object UID. Direct binary deployments use `--publication-writer`
and `--publication-configmap-uid` for both serving and repair. The writer uses
the matching ConfigMap UID, resource version, and identity read before the CR
list. Reconcile and repair neither adopt a new identity from Kubernetes nor
create a replacement for a missing fenced object. Both hosts must use a binary
that understands the fence. Stop older binaries before marking the object.

With the destination writer stopped, the operator changes the writer identity
on the existing ConfigMap using UID/resourceVersion preconditions. An old
write can win before the fence changes, so authorize transfer only after that
change succeeds and the old process is stopped, including its receipt listener.
Confirm exit on the source host and verify that its ledger lock can be acquired.
Deleting a Pod object on an unreachable host is not proof that its process exited.
After the fence commits, writes based on the previous object version conflict;
the old process must reject subsequent reads with the new identity. Stop on
object deletion or identity mismatch. This fence orders cooperating writers;
it does not revoke a Kubernetes credential or constrain a compromised writer.
It also cannot cancel a receipt request that already checked the old assignment
or make a separate WarmorPolicy status write conditional on the ConfigMap's
resourceVersion. Confirming the old listener and process have exited is part of
the transfer. A stored `Active` status still has an expiry and does not establish
writer ownership.

Read the source ledger under its lock after the old process exits and transfer
the full record, including monotonic trust and any reservation consumed by a
conflict. The visible ConfigMap is not a substitute for the ledger. A reservation
ahead of the API needs explicit exact-byte repair under the new fence. Start
the new writer only after verifying the fence, ledger, and approved desired
input; require fresh exact-publication receipts. Keep the retired identity and
any authority to reuse its credentials outside the Kubernetes restore domain.

The runtime fence is implemented; the operational transfer is not automated.
A ConfigMap fence can roll back with the datastore, as can old Deployment and
RBAC settings. Keep every writer stopped across the restore, including any
workload resurrected by it, and invalidate retired access before reconnecting
writers to the API. Recover the authorized assignment from outside the restore
domain; do not use the restored marker to infer ownership.
Qualify both write/fence orderings, a paused writer resuming after transfer,
lost responses, object replacement, and rollback of the fence. An unavailable
source ledger or trust-era change requires separate operator authorization and
a recovery design that preserves node replay floors. Keep the pinned single
`Recreate` writer; the optional fence does not enable automatic failover.

### Local K3s planned writer handover

The two-node Ubuntu/Flannel fixture ran locally built
`d38cf84a3d233baf7e90b37c9a6e1287cba645b3` images. The operator changed the
assignment on the existing ConfigMap while the source writer was live. The real
API returned HTTP 409 to an operator-submitted replacement using the pre-fence
resource version, and the source writer subsequently rejected the new identity.
After the source Pod exited, the operator read the ledger under its lock and
copied the exact record and trust to the destination host.

The destination writer on `warmor-worker` preserved the ConfigMap UID, exact
envelope, WASM, and journal and regained `Active` with two fresh pod-bound TLS
receipts. A new audit edit then advanced sequence 2 to 3 with a new epoch under
the destination identity; the source ledger did not change. The release,
namespace, CRD, and both hosts' fixture directories were removed and cleanup
was verified. Log SHA-256:
`e1678dc6d1d4725bbdffe4324c354f066c83f0acaf6a2aaa2c0f2d721f170145`.
Frozen harness SHA-256:
`f711d1efa36820fe4c8a4e6bc48deddc213f2c77c2691985d0c8cb9716fad633`.

This tested a stale API precondition and an orderly transfer with the complete
source ledger. The local fake-API regression covers both write/fence orderings:
a stale writer PUT after the fence changed, with an ahead reservation repaired
by the destination, and a stale operator fence change after a winning writer
PUT, which leaves the committed publication and ledger intact. The worker
VM crash drill below covers same-disk recovery. Handover after permanent
source-host loss and credential fencing remain open.

### Local K3s stale operator fence update

In a separate two-node `d38cf84` run, the operator prepared a fence change
using the current ConfigMap resourceVersion. The still-authorized writer then
published a supported edit, advancing sequence 2 to 3 and reaching fresh
`Active 2`. The real API returned HTTP 409 to the stale operator update. The
writer assignment, ConfigMap UID, resourceVersion and full payload, and
matching ledger floor and checksum stayed unchanged after the conflict. The
fixture was removed. Passing log SHA-256:
`f614f200aa9a2028217d90fba5007fffa35dc77a9926435894623a824815daf7`.
Frozen harness SHA-256:
`05623a69518a54b4850ba7243d02df7e17454227faee0bfb5f861bc8bc737725`.

### Local K3s paused-source fence refusal

In a separate two-node `d38cf84` run, the operator paused the source
controller task in containerd, changed the ConfigMap writer assignment and
waited 35 seconds. The stored `Active` status with two receipts expired. The
same source container and host PID resumed, rejected the new assignment, and
reported `Error` without counted receipts or a receipt deadline. Its ledger
and the fenced ConfigMap, including resourceVersion, stayed unchanged.

The operator then stopped the source, confirmed its task was gone, and copied
the ledger under lock. Only then did the destination start. It regained two
fresh pod-bound TLS receipts with the fenced ConfigMap and both ledgers
unchanged. Fixture cleanup and NTP restoration were independently verified.
Passing log SHA-256:
`5d29eb67fffc0a9ea76891cfa544551511949e28bfd7ca950e6a1ee43b217ef2`.
Frozen harness SHA-256:
`fad2f0e85b47cbfbb050eed84e345936f87e9fbf3b3dd4d6c10f0802a55cb066`.

This covers a paused source reconciling against the changed assignment after
resume, before the destination starts. It does not exercise a writer PUT or a
receipt/status request already past its fence check when paused.

### Local K3s rollback of the writer assignment

A two-node `d38cf84` drill saved SQLite on the K3s server with the source
writer stopped, transferred the intact ledger, and brought up the destination
on `warmor-worker`. The operator stopped the destination before restoring the
backup on the same server. A 35-second API outage exceeded the 30-second
receipt TTL. The restore erased a post-backup marker and returned the ConfigMap
to the source assignment and the Deployment to zero replicas.

When started explicitly, the approved destination logged a fence mismatch.
Policy status recorded `Error` with no counted receipts or receipt deadline.
The operator stopped the destination, restored the independently approved
assignment, and restarted it. The policy regained `Active` with two fresh
pod-bound TLS receipts measured after the correction. The ConfigMap UID and
exact envelope, WASM, and journal stayed unchanged, as did both writer ledgers.
Fixture cleanup and NTP restoration were independently verified on both guests.
Passing log SHA-256:
`c66b989b5344e3ed27be8ddd6996a03a90e094b981b1586f66f307822cb3151c`.
Frozen harness SHA-256:
`4a03066ff775ad584dd76a10b9f1e79b38c78766ab8a44edc0d6d7f6273611e1`.
SQLite helper SHA-256:
`bd710f390f041b7af8a65bf4646ffa7342ba0cb1a38224acee419ccf44dbc31f`.

Both earlier runs observed the refusal but did not verify recovery: the first
timed out waiting for fresh quorum after the correction, and the second queried
logs before the destination container could start, aborting before correction.
First partial-run log SHA-256:
`9e5232547918d168f8a1274485756567e2ecc129c94b60076fc66079b1917789`.
Second partial-run log SHA-256:
`0779b8f0f8b94d2b0abcb4ba8e06ec4805c86c049e3093bb598d36da06779c2d`.

This qualifies an orderly transfer with both writers stopped at restore and
an intact ledger on each host. It neither establishes ownership from restored
Kubernetes state nor qualifies an abrupt source loss or a restore that can
restart an old writer.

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

### Local K3s daemon audit drill

At `d72e9ba0df4367207745c0876e7e15bf4db6247d`, both disposable Ubuntu
24.04.5 AMD64/BPF LSM nodes on K3s `v1.35.1+k3s1` ran the same standalone
daemon (SHA-256 `eebbd786143532a2ccf0c98b6e3fc81a7928169393836aea4a17de0cfccdbbd4`).
Both enrolled, reached Ready, rejected changed WASM, committed a new signer
over identical bytes, rejected the lower sequence, and recovered sequence 2
after Pod replacement while the old signer was still projected. Removing all
keys withdrew readiness on both nodes. The namespace and lab host state were
removed. Log SHA-256: `ba49d57a722b31951e694b3dfda9c09c161372cc8b03bc8b01ea5798e72308a9`.
This drill used a fixture signer and checked readiness and local checkpoints;
it did not exercise controller signing, authenticated receipt transport, crash
or power-loss durability, or independent workload isolation outcomes.

### Local K3s signed controller and receipts drill

At `c4b06776cd0798745dbb478f2c64444c3d062855`, the experimental Helm profile
ran one pinned controller and one daemon per node on the same two-node K3s
stack. The controller (SHA-256
`87a8143af122cd2fa98086f6654e4c28470b1d8c44b3d01acab0dd74c601a4f8`) and
daemons (SHA-256
`6fb481efa7f315c6b4e1955915b1ee1c93d37218b76251fbcb56f669d0c9c6d9`)
were built from a clean checkout and run in local lab images. The drill
kept NetworkPolicy, verified TLS and pod-bound TokenReview enabled.

The policy reached `Active` with two fresh exact signed activation receipts.
With overlapping trust, rotation advanced sequence 2 to 3 and changed the
envelope ID and epoch while retaining the same WASM digest. The controller
regained quorum after the previous receipt lifetime, then regained it again
after retiring the old key and restarting the controller on its existing
ledger. An explicit `{}` selector stayed `Pending` with no applied-node count.
The release, namespace, CRD and host checkpoint directories were removed.
Log SHA-256: `64cd4e0c01bb4ec9697c90960f005cec44474688666d773e9581647ff7214dae`.

This was a clean enrollment and orderly restart on one stack. It leaves
crash-gap recovery, power loss, writer handover and independent
selected/unrelated Pod outcomes open.

### Local K3s unsigned-to-signed migration

On the same two nodes with the same `c4b0677` images and CRD, the unsigned
receipt-enabled release reached `Active` with two fresh receipts. A Helm
upgrade switched the controller to a separate signed ConfigMap with a new UID
and epoch, built from the current validated policy at its original UID and
generation. The legacy ConfigMap stayed unchanged. The `OnDelete` DaemonSet
strategy let the drill replace the daemons one at a time after signed
publication succeeded.

The existing worker's replacement daemon had no signed checkpoint and refused
startup. While it was unready, the policy was `Published` with one applied
node. Explicit worker enrollment used the sequence from the operator's host
writer ledger. After replacing that Pod, the policy regained `Active` with two
fresh receipts measured after enrollment; both daemon checkpoints matched the
exact writer reservation. Cleanup of the release, namespace, CRD and host
checkpoints was verified. Log SHA-256:
`620569a1db17f1968b945ddee15d264bd2501f3d72e11adda625ede13a0c7349`.

This covered an existing worker's first signed enrollment during a controlled
audit migration.

### Local K3s upgrade from released v0.4.2

The fixture verified the `v0.4.2` release's attested checksum manifest and
both image indexes against the tagged commit and release workflow. It installed
the published chart with the released controller and daemon images pinned by
digest. On two K3s nodes, the unsigned audit policy reached `Active` with two
fresh pod-bound TLS receipts. Upgrading the release to locally built `d38cf84`
images replaced all three Pods and preserved the CRD, policy and publication
ConfigMap UIDs and the policy generation. After removing the temporary receipt
ingress rule used by `v0.4.2`, the replacement Pods reported fresh `Active 2`
through the new chart's exact-source rules. Signed publication was disabled
throughout. Fixture cleanup and NTP restoration were independently verified.
Passing log SHA-256:
`0954de3535ab2c4bb7c95f9494711b01ff2d9ef2bdd1ec5a2ea2053117962b77`.
Frozen harness SHA-256:
`a153a03a91428429cd2eba2d751dde2dfee552c28b83c10b613bc671bf6a7320`.

The initial run stopped before any upgrade after lab clock skew caused TLS
handshake failures and left only one applied node. Initial log SHA-256:
`820e63db0c3d43efde92861be443b1f1db1ffe1e20d18ecffe843c697c3c648c`.

A separate local compatibility check verified the tagged Linux AMD64 archive
attestation and its embedded daemon checksum. The extracted `v0.4.2` daemon
exited with status 2 when passed `--controller-publication-trust` because it
does not recognize that flag. This checks argument rejection only; rolling
back the chart can remove signing arguments entirely. Do not roll a signed
installation back to an unsigned chart and treat daemon readiness as evidence
that signed verification stayed active. See the
[same-image Helm rollback drill](#local-k3s-helm-rollback-to-unsigned-audit).
Compatibility log SHA-256:
`e33ec8085b39f46ad06d743a3cd37f642a2bf8fafcac06e09fbebfac2ecd6943`.

### Local K3s signed-mode binary rollback refusal

In a separate two-node run, the `d38cf84` chart kept signed publication
enabled while substituting the digest-pinned `v0.4.2` images one at a time.
With `OnDelete`, only the worker daemon was replaced for the daemon test. The
released daemon rejected the first signing flag and exited with status 2. The
policy fell to `Published` with only the remaining daemon counted. Restoring
the compatible daemon regained fresh `Active 2`.

The released controller likewise exited with status 2 on its first signing
flag. The last stored `Active 2` status remained visible, but its deadline
expired while the compatible writer was absent. Restoring the compatible
controller required fresh `Active 2`. Across both replacements, the signed
ConfigMap UID and exact payload, the writer ledger checksum, and both daemon
checkpoint checksums stayed unchanged. Cleanup and NTP restoration were
independently verified. This qualifies image-only rollback refusal with signed
arguments retained. A Helm rollback that removes signing configuration is a
separate case, covered below.
Passing log SHA-256:
`55396c5bfdbf71464f26ea6f1683b4e5fe12bcd736858b9435ad8b55a15eb458`.
Frozen harness SHA-256:
`456ee4a0b0af4cc34681ff4a9bb12a22916c8e8ed07b5a86e7f53a9fbacc48ed`.

### Local K3s skew between signed-capable builds

On the two-node fixture, the `d38cf84` chart and signed settings stayed in
place. With `OnDelete`, only the worker daemon moved to `ca71c71` first. The
controller then moved to `ca71c71`, leaving the server daemon at `d38cf84`.
Each replacement regained fresh `Active 2` without changing the ConfigMap
UID, exact payload, or the three checkpoint files. The older writer accepted
a generation-2 policy edit and advanced sequence 2 to 3 with a new signed ID
and epoch. Fresh `Active 2` and all three independently read checkpoint floors
matched the new sequence and publication ID. Restoring the newer binaries
regained fresh `Active 2` with the sequence-3 payload and all three checkpoints
unchanged. Fixture cleanup and NTP restoration were independently verified.

Both were local builds with signing retained and the optional writer fence
disabled: the older writer predates that fence. This covers image skew and
rollback for this unfenced pair. Skew between published signed releases,
compatibility with writer fencing enabled, and chart rollback that removes
signing remain unqualified. The first attempt stopped after the replacement
worker reported a receipt but before the fixture had waited for the Pod's
`Ready` condition; the passing run checked both separately.

Passing log SHA-256:
`5312bb77f4b2d5c52e78442cd8659a5b6881a14cc4c8ecfc12bf03e2f8684d1c`.
Frozen harness SHA-256:
`688d927f002f123c3be364fb8d07d85d370194bf2577a279b7fd8682cd8c5b29`.
Initial log SHA-256:
`b237e90689edaf377a26025cae49e7161630a46f311445ffc158845d743d8e89`.

### Local K3s Helm rollback to unsigned audit

In a separate two-node `d38cf84` run, the fixture installed an unsigned Helm
revision, then upgraded it to signed mode. It kept the chart source, daemon
and controller image IDs, CRD, and policy UID and generation fixed. Both
modes reached fresh `Active 2`. Rolling back to the actual earlier Helm
revision removed the signing arguments. After replacing the `OnDelete`
daemons, the controller and both daemons used the legacy ConfigMap. The Pods
were Ready and unsigned audit reported fresh `Active 2`. The signed ConfigMap's
UID and exact payload, the writer ledger, and both daemon checkpoints stayed
unchanged. Reapplying the signed configuration and replacing the daemons again
restored fresh signed `Active 2` for the exact saved publication without
changing the checkpoints. Cleanup and NTP restoration were independently
verified on both guests.

This demonstrates that Helm can switch acceptance back to unsigned mode even
when signed checkpoints survive. Fresh receipts and Ready Pods in that mode
do not mean signature verification or replay protection is active. For an
installation that requires signing, restrict who can change the controller
and daemon deployment specs and require signing configuration independently
of Helm release history. The chart does not supply that external downgrade
guard. This drill neither qualifies such a guard nor exercises a rollback to
different chart or binary versions.

Passing log SHA-256:
`2fed4e92f180e5aa69d562d13cf0e2ff9eb1d1fd8c0c5d6f7dd5f77b2ad5b30d`.
Frozen harness SHA-256:
`4a58a0bc4c8d9cb2b5d7102d45ea61cc8c6031461602facf419f4f0c4042acc8`.

### Local K3s signing-argument admission check

A separate fixture installed a `ValidatingAdmissionPolicy` and `Deny` binding
outside the Helm release. The policy matched the named DaemonSet and Deployment
in the fixture namespace and required pinned signing arguments. The K3s API
admitted the signed `d38cf84` templates and denied server-side dry-run creates
and merge-patch updates using the unsigned templates. The persisted workloads
were inert: the Deployment had zero replicas and the DaemonSet had no matching
node. The namespace, policy and binding were independently verified absent
after cleanup. An earlier attempt used a resourceVersion captured on create
and encountered a conflict with workload status reconciliation before it could
test update admission.

The rule checks for argument presence on two named workload objects. It does
not establish which executable runs, validate the trust or state mounts, govern
other Pod creation paths, or survive deletion or datastore restore by itself.
It is lab evidence for one guard, not a production downgrade guarantee.

Passing log SHA-256:
`41e5baef096310cb301423a6be86e05ae1356f49442099d489b8ebe708d1ee58`.
Frozen harness SHA-256:
`85940f75c63949bd68a2bc8c1033ab1c08246ebebcecefd846c581babc2cc3e2`.

### Local K3s Helm rollback with a signing-argument guard

The live two-node `d38cf84` fixture reached fresh signed `Active 2` after the
same-image unsigned-to-signed Helm transition. It then installed the external
signing-argument guard and confirmed the API denied removing a required flag
from each workload. `helm rollback` to the actual unsigned revision failed:
the API denied both workload patches. The controller and daemon Pods kept
their UIDs, image IDs and signed configuration. The WarmorPolicy UID and
generation, both ConfigMap UIDs and payloads, and all three independent
checkpoints were unchanged. The controller recorded fresh signed `Active 2`
after the attempted rollback. Cleanup and NTP restoration were independently
verified on both guests.

Helm history still recorded a failed revision and marked the previous signed
revision superseded. The sampled roles, bindings, service accounts, services,
and NetworkPolicies were unchanged in this run. An admission denial is not a
transaction for the Helm release: other charts or revisions can have other
writes, so verify live objects and quorum separately from Helm history. The
guard has the same scope and limits as the argument-only check above. A
production downgrade requirement still needs independently enforced workload
and trust configuration, including after datastore restore.

Passing log SHA-256:
`520d1f32a5a42c5d683e4d2fdf34e8dd260a86f8ceb9ae5eefa102f921240a97`.
Frozen harness and policy helper SHA-256, respectively:
`f96f4ac9cfeeb0d1be9c0eafad22792eb8dca1fdde15104f1dfba8548adb6974` and
`ef8196d923ad0657ff064b172db42b7852e80d7ecba1950b70cf1012891ff3b4`.

### Local K3s new-node admission during publication

With the exact `ca71c71b5d455de72065bd00e790d0b4a09bf24b` local images, a
third K3s VM registered and became Ready. It had no signed checkpoint, and
its Warmor daemon refused to start. DaemonSet desired count rose to three,
and the existing two-node receipt roster no longer sustained `Active`; the
policy reported `Published` without a receipt deadline. The attempts stopped
before confirming the third node's ingress source and before enrollment. One
retry hit a K3s agent startup timeout. With a longer startup allowance, the
next retry passed the agent and containerd checks and reproduced the daemon
refusal and loss of `Active`. The host-network Service probe failed to connect,
and the server capture did not confirm an inbound source. No policy allowlist
entry was inferred from the joiner's route or Pod CIDR. No concurrent
publication during enrollment or three-node receipt quorum was demonstrated.
Log SHA-256: `c3bee0a5758265acde1f96346c4444e88e8f9a2dafe85e010ebf5ce56e5475ef`
(initial observation) and
`36796b814b40e1a12f47a627fba327fa8e5d7435d2469e77eb198c8f92caeca3`
(retry through the Service probe).

A subsequent run correlated SYNs on both Flannel interfaces and observed
`10.42.7.0/32` on the actual receipt Service path. It added only that source
and named Node access, advanced the publication from sequence 2 to 3 before
enrollment, and saw `Active` with three applied nodes after enrollment from
the earlier independent floor. The harness still failed its final freshness
check and cleaned up before comparing the three durable checkpoints. Treat
this as partial evidence; the terminal status and a passing checkpoint
comparison are separate requirements. Log SHA-256:
`bde5f4b915fa62c334a8679768bda15ce8e8edcab6701cb89832a594f1c30be9`.

The clock-aligned retry with the same `ca71c71` binaries passed. The joiner's
observed source changed to `10.42.8.0/32`; the fixture attributed it again from
matching SYNs and added only that address to TCP 9443. The controller's Node
access was restricted to `get` on the three named nodes. A CA-verifying Service
probe succeeded after admission. The operator sampled floor 2 from the writer
ledger before registration, advanced publication to sequence 3 before enrollment,
and verified that only the two existing nodes counted while the joiner remained
unenrolled. After enrollment from floor 2, `Active 3` was measured after
enrollment and before receipt expiry on the pinned writer's clock. The
ConfigMap UID and all publication bytes stayed unchanged across enrollment, and
all three host-local checkpoints matched sequence 3 and the same full envelope
ID. Fixture cleanup and NTP restoration were independently verified. This
qualifies one K3s/Flannel admission path for node-wide audit. Passing log
SHA-256: `50cbb0529c213d7705fc0aa56a3f152be7c6f5453fd87ca43b52d5ec55eb04c8`.
Frozen harness SHA-256:
`d4c209f7c4538e12055ed7290a7bbbce93b72af7e19f89b7604c47c243878b7f`.

### Local K3s signed ConfigMap rollback

A separate drill reused the exact `c4b0677` controller and daemon images on
that stack. A node-wide audit edit advanced the policy generation and the
signed sequence from 2 to 3. After the ConfigMap was replaced with the signed
sequence-2 bytes, the replacement controller and both daemons rejected the
lower sequence. After the old receipts expired, the policy reported
`SnapshotUnavailable` with no applied-node count, and the separate writer
ledger and both daemon checkpoints still matched the exact sequence-3 ID.

Restoring the saved sequence-3 envelope, WASM and journal recovered `Active`
with two fresh exact receipts, measured after restoration. The ConfigMap
content and all three checkpoints still matched the saved sequence-3
publication. The release, namespace, CRD and host checkpoint directories were
removed. Log SHA-256:
`03f301929fa4c10717eee2237c0d3e7b74ea35733fb936a90f3ea5359a67f6de`.
This recovery used the saved exact current bytes with the desired policy still
at generation 2. It does not recover a missing candidate from the ledger alone.

### Local K3s signed SQLite rollback

Another drill used the same `c4b0677` images and independent host checkpoints.
It saved and integrity-checked the complete SQLite database directory and
stored the matching server token separately from the live database. After a
post-backup marker write and fresh quorum at sequence 3, it restored the
backup on the same host with a 35-second API outage (receipt maximum age:
30 seconds). The marker disappeared, the policy returned to generation 1
with its original UID, and the ConfigMap returned to the exact sequence-2
envelope, WASM and journal under the original ConfigMap UID.

The replacement writer and both daemons rejected sequence 2. The policy
reported `SnapshotUnavailable` without applied nodes or an expiry, and all
three host checkpoints retained the exact sequence-3 ID. With the writer
stopped, the drill reapplied the post-backup policy edit to recover generation
2 and replaced the ConfigMap with the saved sequence-3 bytes. After restarting
the writer, two fresh receipts restored `Active` without advancing the sequence
or changing the ID or epoch. The release, namespace, CRD, host checkpoints and
temporary SQLite copies were removed. Log SHA-256:
`8bc6cbd82c395fd44d20d3d061b6d356375299b164d892df7b9a212f4e02ce2f`.

This qualifies manual exact-publication recovery on the same SQLite host with
the newer desired input and bytes available. It does not qualify automatic
recovery, key or trust rollback, server replacement, or other datastores.

### Reservation interruption before the API write

A Linux regression runs the writer in a separate process with the on-disk
ledger and a fake Kubernetes API. The writer exits without cleanup after the
durable reservation but before the ConfigMap write. A replacement controller
reopens the ledger and refuses publication and receipt solicitation while the
API holds the old ConfigMap. A separate repair invocation reads the exact
envelope, WASM, and journal from the ledger. The regression checks conflicting
API writes, readback after an ambiguous write response, and explicit
create-if-absent, without changing sequence, ID, or epoch. It does not
simulate VM power loss.

### Repairing a reservation missing from the API

Stop the writer and confirm it has exited. The writer's version-2 ledger
record atomically stores the exact journal alongside the envelope, WASM, replay
floor and trust mark. Daemon records and projections still exclude the journal.
For a version-1 ledger, pass `--publication-repair-journal=FILE` with an
independently saved copy. Its exact bytes must match the signed digest and
source summary; a rebuilt or inferred journal is not recovery evidence. Use a
compatible controller binary: older binaries refuse the version-2 ledger.

On the pinned ledger host, use `warmor-controller --publication-repair=ID`
with the exact `--publication-{installation,trust,ledger}`, ConfigMap and
watch arguments used for enrollment, and a verified HTTPS Kubernetes config
with `get` and `update` on the managed ConfigMap. Repair requires the exact
trust revision already installed in the ledger; resolve trust changes
separately. Approve the full ID from the
independent ledger and pass `--publication-repair-uid=UID` and
`--publication-repair-resource-version=VERSION` from the inspected object.
For an absent ConfigMap, explicitly pass `--publication-repair-create`
instead; this requires `create` permission. Repair takes the writer's lock,
does not use the signing key or serve receipts, and reads back the exact
payload after a successful or ambiguous response. It neither advances the
publication floor nor refreshes a stale write precondition. If it reports
conflict or could not confirm the write, inspect the object and ledger before
authorizing another operation.

With the writer stopped, restore or confirm the approved desired CR state
before restarting it. Honor `receiptExpiresAt`; after an outage past that
deadline, require fresh receipts for the restored publication. An unavailable
journal or ledger requires a separately authorized procedure. Repair covers
one exact reservation on the existing ledger host; it does not provide
cross-host writer fencing or authorize a new era.

### Local K3s missing-journal repair

The two-node Ubuntu/Flannel fixture used locally built `ca71c71b5d455de72065bd00e790d0b4a09bf24b`
controller and daemon images. After fresh `Active 2` at sequence 2, the operator
stopped the writer, removed the accepted-source journal from the ConfigMap, and
changed its resource version with a metadata edit. The one-shot CLI rejected
the stale resource version without writing. After the prior receipt deadline
expired, the CLI restored the exact envelope, WASM, and journal from the pinned
host's ledger over verified HTTPS. ConfigMap UID, signed ID, sequence, epoch,
and the on-disk ledger checksum were unchanged; the unrelated annotation was
preserved. Restarting the writer recovered `Active 2` from fresh pod-bound TLS
receipts. Fixture cleanup was verified. Log SHA-256:
`06a961b3a043ba68aa3511e2adf54181fc8a45947f8cdce804daa62395a745cb`.

This run exercised repair against the real API and fresh receipt recovery. The
abrupt pre-write process exit and ambiguous write response are covered by the
local fake-API regression. Neither establishes power-loss durability.

### Local K3s writer VM crash and same-disk recovery

In a separate `d38cf84` drill, the fenced writer ran on the worker guest so
the K3s API remained on the surviving server. An audit edit advanced the
publication from sequence 2 to 3. Before the crash, the writer ledger and both
daemon checkpoints independently matched the sequence and full envelope ID,
and the controller recorded fresh `Active 2`.

The lab killed the verified worker QEMU process while the writer task was
running. With the guest off, the API stayed available, the existing receipt
deadline expired, and the signed ConfigMap stayed unchanged. No destination
writer started. After booting the same qcow2 disk, a new guest boot ID and
controller container ID confirmed the restart. The writer kept its original
assignment and recovered fresh `Active 2`. The complete ConfigMap, including
UID, resourceVersion, exact envelope, WASM and journal, and all three checkpoint
checksums were unchanged. Cleanup and NTP restoration were independently
verified on both guests.

The cut was after confirmed publication and daemon activation, with host
storage and the API server still running. It did not interrupt a reservation,
an in-flight API write or an activation commit. It does not qualify permanent
source-host or disk loss, host-storage power loss, or cross-host failover.

Passing log SHA-256:
`6439db2b6de959f69c81d7f7d424b35aa10077f04f2c3a583934c895388742bc`.
Frozen harness and VM helper SHA-256, respectively:
`e779b8ad74562c0ce07c72adb969f44db28bcc3dea7a2a425fa869773503060e` and
`d394cb435654da9cab69a829c82f19ca6877436be967481bde06ab110bc0a753`.

### Local K3s missing writer ledger refusal

In a two-node `d38cf84` run, the operator stopped the signing controller and
moved its ledger record aside under the directory lock. The replacement writer
refused startup despite the intact signed ConfigMap. The last quorum expired;
the replacement did not recreate the ledger or change the ConfigMap.
Restoring the exact ledger under lock and restarting the writer regained fresh
`Active 2`. The ConfigMap UID, resourceVersion and payload, and both daemon
checkpoint checksums stayed unchanged. Cleanup and NTP restoration were
independently verified. This exercises startup refusal and recovery with the
original ledger available; it does not qualify recovery from permanent loss.
Passing log SHA-256:
`bcb13cb0bf6c8ed3646852e232705cc3b0179dd8b8258739eb09a8b8d8596b05`.
Frozen harness SHA-256:
`57c9fb18c1653ecc5b87c86d9f1a3a85f2fca86d9b7eaf7e36b608bbf84b58a2`.

## Experimental Linux audit deployment

Enable `controller.signedPublication` only with compatible daemon and
controller images. The chart uses `<fullname>-signed-policy`, separate from
the legacy ConfigMap. Bootstrap from the current validated policy resources
and image default. An existing file at the signed ConfigMap name must be an
exact verified ledger reservation; an unsigned journal is never imported.
Before changing an existing installation, resolve invalid CR edits whose old
unsigned accepted generations must be retained.

Provision dedicated host directories outside the Kubernetes datastore restore
domain. On the pinned controller host, provide `trust.json` and an empty mode
0700 `ledger/`, accessible to UID 1000. On every daemon host, provide its own
`trust.json` and mode 0700 `state/`. Trust must name the independently chosen
installation, era, key IDs and exact ConfigMap namespace/name and watch scope
(use an empty watch namespace for cluster-wide mode). Run controller enrollment
as UID 1000 using `--publication-enroll=N`, `--publication-{installation,trust,ledger}`
and the exact ConfigMap and watch arguments. Enroll each daemon separately with
its `--controller-publication-enroll=N` and corresponding target and trust flags.
Use operator-established sequence minima, not values read from a projection.
Provision an Ed25519 PKCS#8 PEM as `private-key.pem` in the controller-only Secret.

The controller reserves the exact verified envelope, WASM and journal in its ledger
before sending the ConfigMap write. The next reconcile and the receipt server
require the ConfigMap to contain that exact publication, including the journal
whose digest is signed in the envelope. If a write is lost or ambiguous and
the ConfigMap does not contain the exact reservation, the writer stops
publishing and soliciting receipts. Use the explicit repair above if the
exact reservation is available. Host loss and authorized era changes still
require a qualified recovery protocol.
Keep one `Recreate` writer pinned to its ledger host. For key rotation, stage
overlapping public trust first, replace the writer with the new key, confirm
fresh receipts, then retire the old key. Controller signer and trust inputs are
read at startup; daemon trust file updates use the stable lock documented in
the [publication package](../../internal/crypto/publication/README.md).
