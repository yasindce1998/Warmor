//go:build linux && integration

package ebpf

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Run in the host namespaces of a disposable Kubernetes node. Another process
// runs /bin/sh -c 'sleep 20; :' <marker> in a nonroot test pod on this node.
// Match the exact, per-run marker; do not emit unrelated captured events.
func TestKubernetesExecCgroupObservation(t *testing.T) {
	marker := os.Getenv("WARMOR_KUBE_EXEC_MARKER")
	if marker == "" {
		t.Skip("requires an external Kubernetes exec driver and a disposable node")
	}
	if !strings.HasPrefix(marker, "warmor-kube-cgroup-") || len(marker) >= ExecveArgLen {
		t.Fatal("provide a unique marker that fits in one captured argv slot")
	}
	if os.Geteuid() != 0 {
		t.Fatal("host observer must run as root")
	}
	if err := RequireCgroupV2("/sys/fs/cgroup"); err != nil {
		t.Fatal(err)
	}
	loader, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := loader.Close(); err != nil {
			t.Error(err)
		}
	})
	loader.processReader.SetDeadline(time.Now().Add(55 * time.Second))
	fmt.Println("READY: Kubernetes exec cgroup observation")
	for {
		event, err := loader.ReadProcessEvent()
		if err != nil {
			t.Fatalf("no matching exec event: %v", err)
		}
		if event.Filename != "/bin/sh" || !slices.Equal(event.Args, []string{"/bin/sh", "-c", "sleep 20; :", marker}) {
			continue
		}
		if event.UID != 65532 || event.GID != 65532 || event.PID == 0 || event.KernelTimestampNS == 0 || len(event.TruncatedFields) != 0 {
			t.Fatal("matching event did not carry the expected nonroot identity and complete capture")
		}
		id, err := GetPIDCgroupID(event.PID)
		if err != nil {
			t.Fatalf("resolve live marker process cgroup: %v", err)
		}
		if event.CgroupID == 0 || id != event.CgroupID {
			t.Fatalf("cgroup mismatch: kernel event %d, host inode %d", event.CgroupID, id)
		}
		fmt.Printf("PASS: exec cgroup=%d uid=%d\n", id, event.UID)
		return
	}
}
