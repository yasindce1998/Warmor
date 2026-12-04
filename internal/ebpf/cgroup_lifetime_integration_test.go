//go:build linux && integration

package ebpf

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// This observer runs only when supplied a separately built test ELF on a
// disposable node. It neither loads enforcement hooks nor uses runtime claims.
func TestCgroupEventLifetimeProbe(t *testing.T) {
	object := os.Getenv("WARMOR_CGROUP_LIFETIME_PROBE_OBJECT")
	if object == "" {
		t.Skip("requires the test-only cgroup lifetime ELF and a disposable node")
	}
	const root = "/sys/fs/cgroup"
	if err := RequireCgroupV2(root); err != nil {
		t.Fatal(err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	var probe struct {
		Observe *ebpf.Program `ebpf:"observe_cgroup_lifetime"`
		Tokens  *ebpf.Map     `ebpf:"lifetime_tokens"`
		Cgroups *ebpf.Map     `ebpf:"probe_cgroups"`
		Samples *ebpf.Map     `ebpf:"lifetime_samples"`
	}
	if err := spec.LoadAndAssign(&probe, nil); err != nil {
		t.Fatal(err)
	}
	defer probe.Observe.Close()
	defer probe.Tokens.Close()
	defer probe.Cgroups.Close()
	defer probe.Samples.Close()
	reader, err := ringbuf.NewReader(probe.Samples)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tracepoint, err := link.Tracepoint("syscalls", "sys_enter_execve", probe.Observe, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tracepoint.Close()

	lab, err := os.MkdirTemp(root, "warmor-lifetime-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(lab); err != nil {
			t.Error(err)
		}
	})
	type testCgroup struct {
		file *os.File
		id   uint64
	}
	create := func(name string) testCgroup {
		t.Helper()
		path := filepath.Join(lab, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Error(err)
			}
		})
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		var st syscall.Stat_t
		if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		if err := probe.Cgroups.Put(st.Ino, uint8(1)); err != nil {
			t.Fatal(err)
		}
		return testCgroup{file: f, id: st.Ino}
	}
	const uid = 65532
	run := func(cg testCgroup) uint32 {
		t.Helper()
		cmd := exec.Command("/usr/bin/id", "-u")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			UseCgroupFD: true, CgroupFD: int(cg.file.Fd()),
			Credential: &syscall.Credential{Uid: uid, Gid: uid},
		}
		output, err := cmd.CombinedOutput()
		if err != nil || string(output) != "65532\n" {
			t.Fatalf("nonroot exec: %q: %v", output, err)
		}
		return uint32(cmd.Process.Pid)
	}
	check := func(cg testCgroup, pid uint32, token uint64) {
		t.Helper()
		reader.SetDeadline(time.Now().Add(3 * time.Second))
		record, err := reader.Read()
		if err != nil {
			t.Fatal(err)
		}
		var sample struct {
			CgroupID uint64
			Token    uint64
			PID      uint32
			UID      uint32
		}
		if len(record.RawSample) != binary.Size(sample) {
			t.Fatalf("unexpected lifetime record length %d", len(record.RawSample))
		}
		if _, err := binary.Decode(record.RawSample, binary.NativeEndian, &sample); err != nil {
			t.Fatal(err)
		}
		if sample.CgroupID != cg.id || sample.PID != pid || sample.UID != uid || sample.Token != token {
			t.Fatalf("got %+v, want cgroup=%d pid=%d uid=%d token=%d", sample, cg.id, pid, uid, token)
		}
	}

	selected, unrelated := create("selected"), create("unrelated")
	selectedKey := uint32(selected.file.Fd())
	if err := probe.Tokens.Update(selectedKey, uint64(1), ebpf.UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	old := run(selected)
	unbound := run(unrelated)
	if err := probe.Tokens.Update(selectedKey, uint64(2), ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	rotated := run(selected)
	if err := probe.Tokens.Delete(selectedKey); err != nil {
		t.Fatal(err)
	}
	revoked := run(selected)
	if err := probe.Tokens.Update(selectedKey, uint64(3), ebpf.UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	rebound := run(selected)
	if err := selected.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(lab, "selected")); err != nil {
		t.Fatal(err)
	}
	replacement := create("selected")
	recreated := run(replacement)

	// Read only after rotation and removal. The queued events must still carry
	// their original values, while the same-path replacement starts unbound.
	check(selected, old, 1)
	check(unrelated, unbound, 0)
	check(selected, rotated, 2)
	check(selected, revoked, 0)
	check(selected, rebound, 3)
	check(replacement, recreated, 0)
	t.Log("nonroot exec events retained their event-time tokens after rotation, revocation, and cgroup removal")
}
