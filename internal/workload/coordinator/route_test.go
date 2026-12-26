package coordinator

import (
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/yasindce1998/warmor/internal/compiler"
	"github.com/yasindce1998/warmor/internal/workload"
	"github.com/yasindce1998/warmor/internal/workload/manifest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func testManifestForRoute(t *testing.T) *manifest.Manifest {
	t.Helper()
	raw := `name: base
version: 1
rules:
  - name: r
    event: process
    conditions: {all: [{comm: "bad"}]}
    action: deny
default_action: allow
`
	art := func(ns, uid string) manifest.Source {
		return manifest.Source{
			Namespace: ns, UID: types.UID(uid), AcceptedGeneration: 1, ABI: 3,
			Artifact: manifest.Artifact{Digest: digest.FromString(raw), Size: len(raw), MediaType: manifest.SourceMediaType},
		}
	}
	base := art("system", "base")
	add := art("alpha", "add")
	doc := manifest.Document{
		Version: manifest.Version, Generation: 1, Compiler: compiler.Version,
		Composition: manifest.CompositionVersion, Posture: manifest.Posture,
		Baseline:  &base,
		Unknown:   manifest.ScopeHandling{Mode: "audit-only"},
		KnownHost: manifest.ScopeHandling{Mode: "audit-only"},
		Additions: []manifest.Addition{{
			Source:   add,
			Selector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "alpha"}},
		}},
	}
	m, err := manifest.New(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testCoordinatorView(t *testing.T, until time.Time) (*Coordinator, View) {
	t.Helper()
	const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	snap, err := workload.NewSnapshot(workload.Inputs{
		NodeName: "node",
		Runtime:  "containerd",
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{UID: "pod-1", Name: "app", Namespace: "alpha", Labels: map[string]string{"app": "alpha"}},
			Spec:       corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "main"}}},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
				Name: "main", ContainerID: "containerd://" + cid,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}}},
		}},
		Inventory: workload.Inventory{
			Containers: []*runtimeapi.Container{{
				Id: cid, PodSandboxId: "sb", State: runtimeapi.ContainerState_CONTAINER_RUNNING,
				Metadata: &runtimeapi.ContainerMetadata{Name: "main"},
			}},
			Sandboxes: []*runtimeapi.PodSandbox{{
				Id: "sb", State: runtimeapi.PodSandboxState_SANDBOX_READY,
				Metadata: &runtimeapi.PodSandboxMetadata{Uid: "pod-1", Name: "app", Namespace: "alpha"},
			}},
		},
		Bindings: []workload.Binding{{CgroupID: 42, Lifetime: "boot:1", ContainerID: cid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := &publication{epoch: 7, until: until, snapshot: snap, ready: true}
	c := &Coordinator{}
	c.current.Store(pub)
	return c, c.Current()
}

func TestRouteWithView_FreshnessAndEpochFencing(t *testing.T) {
	m := testManifestForRoute(t)

	// Nil manifest fails closed.
	if _, err := RouteWithView(nil, View{}, 42, "boot:1", false); err == nil {
		t.Fatal("expected error for nil manifest")
	}

	// Zero/unready View fails closed to Unknown + Unavailable even with host evidence.
	d, err := RouteWithView(m, View{}, 42, "boot:1", true)
	if err != nil || d.Reason != Unavailable || d.Epoch != 0 || d.Selection.Scope() != manifest.Unknown || !d.Selection.AuditOnly() {
		t.Fatalf("zero view routed as %+v err=%v", d, err)
	}

	// Expired View fails closed to Unknown + Unavailable.
	_, expired := testCoordinatorView(t, time.Now().Add(-time.Second))
	d, err = RouteWithView(m, expired, 42, "boot:1", true)
	if err != nil || d.Reason != Unavailable || d.Epoch != 0 || d.Selection.Scope() != manifest.Unknown {
		t.Fatalf("expired view routed as %+v err=%v", d, err)
	}

	// Live View routes Verified matching Pod with its epoch.
	c, live := testCoordinatorView(t, time.Now().Add(time.Minute))
	d, err = RouteWithView(m, live, 42, "boot:1", false)
	if err != nil || d.Reason != workload.Verified || d.Epoch != 7 || d.Selection.Scope() != manifest.VerifiedPod || !d.Selection.Matched() {
		t.Fatalf("live verified pod routed as %+v err=%v", d, err)
	}

	// Live View routes UnknownCgroup to KnownHost only with positive host evidence.
	d, err = RouteWithView(m, live, 999, "boot:1", true)
	if err != nil || d.Reason != workload.UnknownCgroup || d.Epoch != 7 || d.Selection.Scope() != manifest.KnownHost {
		t.Fatalf("live unknown with host evidence routed as %+v err=%v", d, err)
	}
	d, err = RouteWithView(m, live, 999, "boot:1", false)
	if err != nil || d.Reason != workload.UnknownCgroup || d.Epoch != 7 || d.Selection.Scope() != manifest.Unknown {
		t.Fatalf("live unknown without host evidence routed as %+v err=%v", d, err)
	}

	// LifetimeMismatch always fails closed to Unknown even with positiveHostEvidence.
	d, err = RouteWithView(m, live, 42, "boot:stale", true)
	if err != nil || d.Reason != workload.LifetimeMismatch || d.Epoch != 7 || d.Selection.Scope() != manifest.Unknown {
		t.Fatalf("lifetime mismatch routed as %+v err=%v", d, err)
	}

	// Replaced View refuses further lookups on the stale handle.
	c.current.Store(&publication{epoch: 8, ready: false})
	d, err = RouteWithView(m, live, 42, "boot:1", true)
	if err != nil || d.Reason != Unavailable || d.Epoch != 0 || d.Selection.Scope() != manifest.Unknown {
		t.Fatalf("replaced view routed as %+v err=%v", d, err)
	}
}
