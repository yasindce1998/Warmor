package manifest

import (
	"testing"

	"github.com/yasindce1998/warmor/internal/workload"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func routeFixtureManifest(t *testing.T) *Manifest {
	t.Helper()
	doc, _ := fixture()
	doc.Additions[0].Selector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "alpha"}}
	return mustManifest(t, doc)
}

func snapshotWithBinding(t *testing.T, cgroupID uint64, lifetime, ns string, labels map[string]string, bindings ...workload.Binding) *workload.Snapshot {
	t.Helper()
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if len(bindings) == 0 {
		bindings = []workload.Binding{{CgroupID: cgroupID, Lifetime: lifetime, ContainerID: id}}
	}
	snap, err := workload.NewSnapshot(workload.Inputs{
		NodeName: "node",
		Runtime:  "containerd",
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{UID: "pod", Name: "app", Namespace: ns, Labels: labels},
			Spec:       corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "main"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
				Name: "main", ContainerID: "containerd://" + id,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}}},
		}},
		Inventory: workload.Inventory{
			Containers: []*runtimeapi.Container{{
				Id: id, PodSandboxId: "sandbox", State: runtimeapi.ContainerState_CONTAINER_RUNNING,
				Metadata: &runtimeapi.ContainerMetadata{Name: "main"},
			}},
			Sandboxes: []*runtimeapi.PodSandbox{{
				Id: "sandbox", State: runtimeapi.PodSandboxState_SANDBOX_READY,
				Metadata: &runtimeapi.PodSandboxMetadata{Uid: "pod", Name: "app", Namespace: ns},
			}},
		},
		Bindings: bindings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestRoute_FailClosedD2Contract(t *testing.T) {
	m := routeFixtureManifest(t)
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Invalid manifest fails closed.
	if _, _, err := Route(nil, nil, 42, "boot:1", false); err == nil {
		t.Fatal("expected error for nil manifest")
	}

	// Nil snapshot routes to Unknown (audit-only), even if positiveHostEvidence is true.
	sel, reason, err := Route(m, nil, 42, "boot:1", true)
	if err != nil || reason != workload.UnknownCgroup || sel.Scope() != Unknown || !sel.AuditOnly() || sel.Matched() {
		t.Fatalf("nil snapshot routed as scope=%s reason=%s audit=%v matched=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), sel.Matched(), err)
	}

	// Verified matching Pod selects addition + baseline.
	snap := snapshotWithBinding(t, 42, "boot:1", "alpha", map[string]string{"app": "alpha"})
	sel, reason, err = Route(m, snap, 42, "boot:1", true)
	if err != nil || reason != workload.Verified || sel.Scope() != VerifiedPod || !sel.Matched() || sel.AuditOnly() {
		t.Fatalf("verified matching pod routed as scope=%s reason=%s audit=%v matched=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), sel.Matched(), err)
	}

	// Verified Pod with empty labels is a real non-matching result (baseline only, Matched=false).
	emptySnap := snapshotWithBinding(t, 42, "boot:1", "alpha", nil)
	sel, reason, err = Route(m, emptySnap, 42, "boot:1", false)
	if err != nil || reason != workload.Verified || sel.Scope() != VerifiedPod || sel.Matched() || len(sel.Sources()) != 1 {
		t.Fatalf("verified empty-label pod routed as scope=%s reason=%s matched=%v sources=%d err=%v", sel.Scope(), reason, sel.Matched(), len(sel.Sources()), err)
	}

	// Unknown cgroup without host evidence routes to Unknown (audit-only).
	sel, reason, err = Route(m, snap, 999, "boot:1", false)
	if err != nil || reason != workload.UnknownCgroup || sel.Scope() != Unknown || !sel.AuditOnly() {
		t.Fatalf("unknown cgroup without host evidence routed as scope=%s reason=%s audit=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), err)
	}

	// Unknown cgroup WITH independent positive host evidence routes to KnownHost (audit-only per fixture).
	sel, reason, err = Route(m, snap, 999, "boot:1", true)
	if err != nil || reason != workload.UnknownCgroup || sel.Scope() != KnownHost || !sel.AuditOnly() {
		t.Fatalf("unknown cgroup with host evidence routed as scope=%s reason=%s audit=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), err)
	}

	// LifetimeMismatch always fails closed to Unknown even with positiveHostEvidence.
	sel, reason, err = Route(m, snap, 42, "boot:WRONG", true)
	if err != nil || reason != workload.LifetimeMismatch || sel.Scope() != Unknown || !sel.AuditOnly() {
		t.Fatalf("lifetime mismatch routed as scope=%s reason=%s audit=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), err)
	}

	// ConflictingIdentity (duplicate cgroup binding) always fails closed to Unknown.
	conflictSnap := snapshotWithBinding(t, 42, "boot:1", "alpha", map[string]string{"app": "alpha"},
		workload.Binding{CgroupID: 42, Lifetime: "boot:1", ContainerID: id},
		workload.Binding{CgroupID: 42, Lifetime: "boot:1", ContainerID: id},
	)
	sel, reason, err = Route(m, conflictSnap, 42, "boot:1", true)
	if err != nil || reason != workload.ConflictingIdentity || sel.Scope() != Unknown || !sel.AuditOnly() {
		t.Fatalf("conflicting identity routed as scope=%s reason=%s audit=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), err)
	}

	// IncompleteIdentity always fails closed to Unknown.
	incompleteSnap := snapshotWithBinding(t, 42, "boot:1", "alpha", map[string]string{"app": "alpha"},
		workload.Binding{CgroupID: 42, Lifetime: "boot:1", ContainerID: ""},
	)
	sel, reason, err = Route(m, incompleteSnap, 42, "boot:1", true)
	if err != nil || reason != workload.IncompleteIdentity || sel.Scope() != Unknown || !sel.AuditOnly() {
		t.Fatalf("incomplete identity routed as scope=%s reason=%s audit=%v err=%v", sel.Scope(), reason, sel.AuditOnly(), err)
	}
}
