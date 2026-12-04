//go:build ignore

#include "warmor_lsm.h"

SEC("lsm/sb_mount")
int BPF_PROG(lsm_mount_check, const char *dev_name, const struct path *path,
	const char *type, unsigned long flags, void *data)
{
	__u64 cgid = bpf_get_current_cgroup_id();

	if (should_skip_cgroup(cgid))
		return 0;

	if (!type)
		return 0;

	char type_buf[64] = {};
	int len = bpf_probe_read_kernel_str(type_buf, sizeof(type_buf), type);
	if (len <= 0)
		return 0;

	struct policy_snapshot snapshot = snapshot_policy(cgid, EVENT_TYPE_MOUNT);
	struct policy_key key = {
		.cgroup_id = cgid,
		.event_type = EVENT_TYPE_MOUNT,
	};
	__builtin_memcpy(key.path, type_buf, sizeof(type_buf));

	// A full buffer means the string may have been truncated. Never consult
	// the policy map for it; let userspace evaluate the event instead.
	struct policy_value *val = 0;
	if (len < (int)sizeof(type_buf)) {
		val = lookup_policy(&snapshot, &key);
	}

	if (val) {
		__sync_fetch_and_add(&val->hit_count, 1);

		if (val->action == ACTION_DENY) {
			__u8 blocked = is_enforce_enabled() && !val->audit;
			emit_lsm_event_aux_generation(snapshot.generation, EVENT_TYPE_MOUNT, blocked, type_buf, len,
				cgid, 0, 0, 0, 0, dev_name, 0);

			// An audit-flagged deny is a would-be denial: log it, never block.
			if (blocked)
				return lsm_deny_errno();
			return 0;
		}

		if (val->audit) {
			emit_lsm_event_aux_generation(snapshot.generation, EVENT_TYPE_MOUNT, 0, type_buf, len,
				cgid, 0, 0, 0, 0, dev_name, 0);
		}
		return 0;
	}

	// No match — emit for userspace evaluation. If the ring is full nobody
	// will evaluate it; --on-event-loss decides (fail closed when configured).
	if (!emit_lsm_event_aux_generation(snapshot.generation, EVENT_TYPE_MOUNT, 0, type_buf, len, cgid, 0, 0, 0, 0, dev_name, 0))
		return lost_verdict(EVENT_TYPE_MOUNT);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
