//go:build ignore

// Test-only observation. Nothing in the daemon loads this program.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

// The checked-in BTF header was generated on a kernel without these fields.
struct kernfs_node___warmor {
	__u64 id;
} __attribute__((preserve_access_index));

struct cgroup___warmor {
	struct kernfs_node___warmor *kn;
} __attribute__((preserve_access_index));

struct css_set___warmor {
	struct cgroup___warmor *dfl_cgrp;
} __attribute__((preserve_access_index));

struct task_struct___warmor {
	struct css_set___warmor *cgroups;
} __attribute__((preserve_access_index));

struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u32); // cgroup directory FD, only used from userspace
	__type(value, __u64);
} lifetime_tokens SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u64);
	__type(value, __u8);
} probe_cgroups SEC(".maps");

struct lifetime_sample {
	__u64 cgroup_id;
	__u64 token;
	__u32 pid;
	__u32 uid;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} lifetime_samples SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int observe_cgroup_lifetime(void *ctx)
{
	struct task_struct___warmor *task = (void *)bpf_get_current_task_btf();
	struct lifetime_sample sample = {};
	int observed = 0;

	bpf_rcu_read_lock();
	struct css_set___warmor *css = task->cgroups;
	if (css) {
		struct cgroup___warmor *cg = css->dfl_cgrp;
		if (cg) {
			// Obtain both fields from the same kernel object. A second
			// current-cgroup lookup could instead see a migrated task.
			sample.cgroup_id = BPF_CORE_READ(cg, kn, id);
			if (sample.cgroup_id && bpf_map_lookup_elem(&probe_cgroups, &sample.cgroup_id)) {
				observed = 1;
				__u64 *token = bpf_cgrp_storage_get(&lifetime_tokens, (void *)cg, 0, 0);
				if (token)
					sample.token = *token;
			}
		}
	}
	bpf_rcu_read_unlock();

	if (!observed)
		return 0;
	sample.pid = bpf_get_current_pid_tgid() >> 32;
	sample.uid = (__u32)bpf_get_current_uid_gid();
	bpf_ringbuf_output(&lifetime_samples, &sample, sizeof(sample), 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
