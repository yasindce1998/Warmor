package coordinator

import (
	"errors"
	"sync"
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

func testManifestWithGen(t *testing.T, gen uint64) *manifest.Manifest {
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
		Version: manifest.Version, Generation: gen, Compiler: compiler.Version,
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

func testSnapshotWithLabels(t *testing.T, lifetime string, labels map[string]string) *workload.Snapshot {
	t.Helper()
	const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	snap, err := workload.NewSnapshot(workload.Inputs{
		NodeName: "node",
		Runtime:  "containerd",
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{UID: "pod-1", Name: "app", Namespace: "alpha", Labels: labels},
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
		Bindings: []workload.Binding{{CgroupID: 42, Lifetime: lifetime, ContainerID: cid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestCommitFence_RevocationBeforeCommit(t *testing.T) {
	m := testManifestForRoute(t)
	_, view := testCoordinatorView(t, time.Now().Add(time.Minute))
	lease, d, err := NewActionLease(m, view, 42, "boot:1", false)
	if err != nil || d.Reason != workload.Verified || d.Selection.Scope() != manifest.VerifiedPod {
		t.Fatalf("unexpected lease decision: d=%+v err=%v", d, err)
	}

	fence := NewCommitFence(d.Epoch, m.Digest())
	retired := 0
	fence.Revoke(func() { retired++ })
	if !fence.Revoked() || retired != 0 {
		t.Fatalf("revoke without writeback: revoked=%v retired=%d", fence.Revoked(), retired)
	}

	actionRan, writebackRan := false, false
	err = fence.Commit(lease, func() error { actionRan = true; return nil }, func() { writebackRan = true })
	if !errors.Is(err, ErrCommitRevoked) || actionRan || writebackRan {
		t.Fatalf("revoked fence allowed commit: err=%v action=%v writeback=%v", err, actionRan, writebackRan)
	}
}

func TestCommitFence_CommitBeforeRevocationRetiresWriteback(t *testing.T) {
	m := testManifestForRoute(t)
	_, view := testCoordinatorView(t, time.Now().Add(time.Minute))
	lease, d, err := NewActionLease(m, view, 42, "boot:1", false)
	if err != nil {
		t.Fatal(err)
	}

	fence := NewCommitFence(d.Epoch, m.Digest())
	var order []string
	err = fence.Commit(lease, func() error {
		order = append(order, "action")
		return nil
	}, func() {
		order = append(order, "writeback")
	})
	if err != nil || !fence.HasWriteback() {
		t.Fatalf("commit failed: err=%v hasWriteback=%v", err, fence.HasWriteback())
	}

	retired := 0
	fence.Revoke(func() {
		retired++
		order = append(order, "retire")
	})
	// Repeated Revoke must be idempotent and not double-retire.
	fence.Revoke(func() { retired++ })
	if retired != 1 || fence.HasWriteback() {
		t.Fatalf("unexpected retire state: retired=%d hasWriteback=%v", retired, fence.HasWriteback())
	}
	want := []string{"action", "writeback", "retire"}
	if len(order) != len(want) || order[0] != want[0] || order[1] != want[1] || order[2] != want[2] {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

func TestCommitFence_RejectsStaleEpochDigestAndIdentityChange(t *testing.T) {
	m := testManifestForRoute(t)
	mOther := testManifestWithGen(t, 2)
	c, view := testCoordinatorView(t, time.Now().Add(time.Minute))
	lease, d, err := NewActionLease(m, view, 42, "boot:1", false)
	if err != nil {
		t.Fatal(err)
	}

	// Nil fence or nil action fails cleanly.
	var nilFence *CommitFence
	if err := nilFence.Commit(lease, func() error { return nil }, nil); err == nil {
		t.Fatal("expected error for nil fence")
	}

	// Mismatched manifest digest is rejected.
	if err := NewCommitFence(d.Epoch, mOther.Digest()).Commit(lease, func() error {
		t.Fatal("digest mismatch must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on digest mismatch, got %v", err)
	}

	// Action error does not run writeback or mark HasWriteback.
	fence := NewCommitFence(d.Epoch, m.Digest())
	writebackRan := false
	sentinel := errors.New("action failed")
	if err := fence.Commit(lease, func() error { return sentinel }, func() { writebackRan = true }); !errors.Is(err, sentinel) || writebackRan || fence.HasWriteback() {
		t.Fatalf("action error mutated writeback state: err=%v writeback=%v has=%v", err, writebackRan, fence.HasWriteback())
	}

	// Unready/zero lease is rejected.
	unreadyLease, unreadyDec, err := NewActionLease(m, View{}, 42, "boot:1", true)
	if err != nil || unreadyDec.Reason != Unavailable {
		t.Fatalf("unexpected unready lease: %+v %v", unreadyDec, err)
	}
	if err := fence.Commit(unreadyLease, func() error {
		t.Fatal("unready lease must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on unready lease, got %v", err)
	}

	// Same epoch with rotated lifetime in View fails revalidation.
	rotatedPub := &publication{epoch: d.Epoch, until: time.Now().Add(time.Minute), snapshot: testSnapshotWithLabels(t, "boot:2", map[string]string{"app": "alpha"}), ready: true}
	c.current.Store(rotatedPub)
	if err := fence.Commit(lease, func() error {
		t.Fatal("rotated lifetime must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on rotated lifetime, got %v", err)
	}

	// Same epoch with relabeled Pod changing Selection.Digest fails revalidation.
	relabeledPub := &publication{epoch: d.Epoch, until: time.Now().Add(time.Minute), snapshot: testSnapshotWithLabels(t, "boot:1", map[string]string{"app": "other"}), ready: true}
	c.current.Store(relabeledPub)
	if err := fence.Commit(lease, func() error {
		t.Fatal("relabeled pod must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on relabeled pod, got %v", err)
	}

	// Expired View fails revalidation.
	_, expiredView := testCoordinatorView(t, time.Now().Add(-time.Second))
	expiredLease := lease
	expiredLease.view = expiredView
	if err := fence.Commit(expiredLease, func() error {
		t.Fatal("expired view must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on expired view, got %v", err)
	}

	// Replaced View (new epoch) fails revalidation.
	c2, view2 := testCoordinatorView(t, time.Now().Add(time.Minute))
	lease2, d2, err := NewActionLease(m, view2, 42, "boot:1", false)
	if err != nil {
		t.Fatal(err)
	}
	fence2 := NewCommitFence(d2.Epoch, m.Digest())
	c2.current.Store(&publication{epoch: d2.Epoch + 1, until: time.Now().Add(time.Minute), ready: false})
	if err := fence2.Commit(lease2, func() error {
		t.Fatal("replaced view must not run action")
		return nil
	}, nil); !errors.Is(err, ErrCommitRevoked) {
		t.Fatalf("expected ErrCommitRevoked on replaced view, got %v", err)
	}
}

func TestCommitFence_ConcurrentCommitAndRevokeOrderings(t *testing.T) {
	m := testManifestForRoute(t)
	_, view := testCoordinatorView(t, time.Now().Add(time.Minute))
	lease, d, err := NewActionLease(m, view, 42, "boot:1", false)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 200; i++ {
		fence := NewCommitFence(d.Epoch, m.Digest())
		var (
			mu            sync.Mutex
			writebackDone bool
			retired       bool
			retireSawWB   bool
		)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = fence.Commit(lease, func() error { return nil }, func() {
				mu.Lock()
				writebackDone = true
				mu.Unlock()
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			fence.Revoke(func() {
				mu.Lock()
				retired = true
				retireSawWB = writebackDone
				mu.Unlock()
			})
		}()
		close(start)
		wg.Wait()

		// Invariant: either writeback never ran (revoke won), or retire ran
		// strictly after writeback completed (commit won).
		if writebackDone && (!retired || !retireSawWB) {
			t.Fatalf("iteration %d violated ordering: writebackDone=%v retired=%v retireSawWB=%v",
				i, writebackDone, retired, retireSawWB)
		}
		if !writebackDone && retired {
			t.Fatalf("iteration %d retired without writeback", i)
		}
	}
}
