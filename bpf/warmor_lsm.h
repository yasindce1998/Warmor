#ifndef __WARMOR_LSM_H
#define __WARMOR_LSM_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EVENT_TYPE_EXEC    0
#define EVENT_TYPE_FILE    1
#define EVENT_TYPE_NETWORK 2
#define EVENT_TYPE_BIND    3
#define EVENT_TYPE_LISTEN  4
#define EVENT_TYPE_PTRACE  5
#define EVENT_TYPE_MOUNT   6
#define EVENT_TYPE_INTEGRITY 7 // exec refused (or would be) by lsm_integrity

#define ACTION_ALLOW 0
#define ACTION_DENY  1

// Keep this return as a separate constant in the BPF instructions. Clang
// can otherwise negate the decision bit to produce 0/-EPERM, losing the
// required LSM return bounds on some kernel verifiers.
static __always_inline int lsm_deny_errno(void)
{
	int deny = -1; // -EPERM
	barrier_var(deny);
	return deny;
}

#define POLICY_MAP_MAX_ENTRIES 65536
// Default ring size; userspace can resize it before load (--lsm-ringbuf-size).
#define LSM_RINGBUF_SIZE (4 * 1024 * 1024)

// Wake the reader once this much data is queued instead of on every event.
// Waking costs far more than queueing (a reader wakeup is ~10-20 us, a queue
// ~0.1 us), so per-event wakeups made bursts overflow the ring. Userspace
// also polls with a short deadline, so a lone event is never left waiting.
#define LSM_WAKEUP_BYTES (64 * 1024)

// Number of event types (EVENT_TYPE_*), the size of lsm_drops.
#define LSM_EVENT_TYPES 8

// What to do with an operation whose event could not be queued because the
// ring is full (lsm_config.on_loss). The policy map had no entry for it, so
// userspace will never evaluate it.
#define ON_LOSS_LOG  0 // allow it, count the drop (default)
#define ON_LOSS_DENY 1 // refuse it in enforce mode

// Exact operation identity, not a digest. All unused bytes MUST be zero.
// Strings are literal hook bytes, not resolved inode identities. IPv4-mapped
// IPv6 normalizes to IPv4, matching net.IP.String in the event decoders.
#define WARMOR_POLICY_PATH_MAX 256
struct policy_key {
	// For ptrace this is the TARGET task's cgroup id (the value otherwise
	// only reported in warmor_event.aux_id), so a feedback DENY is scoped to
	// the target's container. Every other hook keeps the subject's cgroup.
	__u64 cgroup_id;
	__u8  event_type;
	__u8  family;
	__u8  port[2]; // network byte order, including listen
	__u8  address[16]; // IPv4 in first four bytes, zero tail
	// For ptrace this holds the target's comm (<= 15 usable bytes); all
	// remaining bytes stay zero. EVENT_TYPE_PTRACE separates it from exec.
	char  path[WARMOR_POLICY_PATH_MAX];
	__u8  pad[4];
};

_Static_assert(sizeof(struct policy_key) == 288, "policy_key ABI");

static __always_inline void endpoint_key(struct policy_key *key, __u16 family,
		__u16 port, __u32 addr_v4, const __u8 *addr_v6)
{
	key->family = family;
	__builtin_memcpy(key->port, &port, 2);
	if (family == 2) {
		__builtin_memcpy(key->address, &addr_v4, 4);
	} else if (family == 10) {
		if (addr_v6[0] == 0 && addr_v6[1] == 0 && addr_v6[2] == 0 &&
		    addr_v6[3] == 0 && addr_v6[4] == 0 && addr_v6[5] == 0 &&
		    addr_v6[6] == 0 && addr_v6[7] == 0 && addr_v6[8] == 0 &&
		    addr_v6[9] == 0 && addr_v6[10] == 255 && addr_v6[11] == 255) {
			key->family = 2;
			__builtin_memcpy(key->address, addr_v6 + 12, 4);
		} else {
			__builtin_memcpy(key->address, addr_v6, 16);
		}
	}
}

// Policy map value: action + metadata
struct policy_value {
	__u8  action;     // ACTION_ALLOW or ACTION_DENY
	__u8  audit;      // 1 = log even on allow
	__u16 pad;
	__u32 hit_count;
};

// LSM event sent to userspace for events without a policy map hit
struct warmor_event {
	__u32 pid;
	__u32 uid;
	__u32 gid;
	char  comm[16];
	char  filename[256];
	__u64 timestamp;
	__u64 cgroup_id;
	__u8  event_type;
	__u8  decision;     // 0=pass/audit (needs userspace), 1=actually refused
	__u16 remote_port;
	__u32 remote_addr_v4;
	__u8  remote_addr_v6[16];
	__u16 family;       // AF_INET/AF_INET6/AF_UNIX for network events, 0 otherwise
	__u16 pad[3];
	// Hook-specific extras. mount: aux = source (dev_name). ptrace: aux_id =
	// the target task's cgroup id. Zero for every other hook.
	char  aux[64];
	__u64 aux_id;
	// 0 = legacy/unversioned hook; otherwise the immutable policy snapshot ID.
	__u64 policy_generation;
};

// Shared policy map — all LSM programs reference the same map via BTF.
// LRU so that, once full, userspace syncs evict the least recently used
// decision instead of failing: an evicted rule only costs a userspace
// evaluation on the next miss.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, POLICY_MAP_MAX_ENTRIES);
	__type(key, struct policy_key);
	__type(value, struct policy_value);
} policy_map SEC(".maps");

// Ring buffer for events that need userspace evaluation
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, LSM_RINGBUF_SIZE);
} lsm_events SEC(".maps");

// Events that could not be queued because the ring was full, per event type.
// A dropped miss is an operation nobody evaluated, so this must never be
// silent.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, LSM_EVENT_TYPES);
	__type(key, __u32);
	__type(value, __u64);
} lsm_drops SEC(".maps");

struct lsm_config {
	__u32 on_loss; // ON_LOSS_*
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lsm_config);
} lsm_cfg SEC(".maps");

// Cgroup filter: if non-empty (sentinel key=0 present), only process listed cgroups
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} lsm_cgroup_filter SEC(".maps");

// LSM enforce toggle: key=0, value=1 means enforce; value=0 means audit-only
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} lsm_enforce SEC(".maps");

// Upper bound on the bytes fnv1a_hash will consume. Matches the largest
// string buffer we hash (and warmor_event.filename), so the hash covers the
// whole string, exactly like userspace HashPattern. Hashing only a prefix
// would let a rule for one string match every string sharing that prefix.
#define WARMOR_HASH_STR_MAX 256

// FNV-1a 32-bit hash of a NUL-terminated string of at most len bytes, read
// from a buffer of size bytes. Bytes are hashed unsigned (char is signed on the
// BPF target), so the result equals Go's hash/fnv New32a over the same bytes.
// The loop is bounded by the buffer size, a constant at every call site once
// inlined, so the verifier can prove each read stays inside the buffer
// (bounded loops, kernel >= 5.3). Call it through fnv1a_hash() below.
static __always_inline __u32 fnv1a_hash_bounded(const char *data, int len,
						 const int size)
{
	__u32 hash = 2166136261u;
	for (int i = 0; i < size; i++) {
		if (i >= len || data[i] == 0)
			break;
		hash ^= (__u32)(__u8)data[i];
		hash *= 16777619u;
	}
	return hash;
}

// buf must be a char array (not a pointer) so sizeof gives its real size.
#define fnv1a_hash(buf, len) ({						\
	_Static_assert(sizeof(buf) <= WARMOR_HASH_STR_MAX,		\
		       "hash buffer larger than WARMOR_HASH_STR_MAX");	\
	fnv1a_hash_bounded((buf), (len), sizeof(buf));			\
})

// Check if cgroup filtering is active and this cgroup should be skipped
static __always_inline int should_skip_cgroup(__u64 cgid)
{
	__u8 *val = bpf_map_lookup_elem(&lsm_cgroup_filter, &cgid);
	if (val)
		return 0; // cgroup is in the filter — process it

	__u64 sentinel = 0;
	__u8 *sentinel_val = bpf_map_lookup_elem(&lsm_cgroup_filter, &sentinel);
	if (sentinel_val)
		return 1; // filter is active but cgroup not in it — skip

	return 0; // filter is empty — process all
}

// Check if enforcement is enabled (vs audit-only)
static __always_inline int is_enforce_enabled(void)
{
	__u32 key = 0;
	__u8 *val = bpf_map_lookup_elem(&lsm_enforce, &key);
	if (val && *val == 1)
		return 1;
	return 0;
}

// Default-deny domains: when userspace has proven a (cgroup, event_type)
// domain's policy-map entries are a complete allowlist, it marks the domain
// here and a policy-map miss denies instead of allowing. The key mirrors
// policy_key's cgroup+event_type (operation identity does not apply). A plain HASH,
// not LRU: the marking must never be evicted — an evicted marking silently
// reopens the allow-on-miss hole it closed.
struct default_deny_key {
	__u64 cgroup_id;
	__u8  event_type;
	__u8  pad[7];
};

// value: DEFAULT_DENY_MODE_DENY or DEFAULT_DENY_MODE_AUDIT. 0 is not a valid
// value, so the helper's 0 return unambiguously means "not marked".
#define DEFAULT_DENY_MODE_DENY  1 // refuse (with -EPERM in enforce mode)
#define DEFAULT_DENY_MODE_AUDIT 2 // emit the would-deny, allow through
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct default_deny_key);
	__type(value, __u8);
} default_deny SEC(".maps");

// Opt-in generation state. A single map-in-map replacement publishes rules,
// default-deny domains and their generation ID together. The inner HASH is
// deliberately not LRU: eviction must not remove a static allowlist or marker.
// No populated inner map is retained by the legacy loader. Linux 6.1 needs no newer
// kfuncs, dynamic inner-map sizes, or nested map-in-map support for this layout.
// Reserved family 255 cannot be produced by an exact rule; event_type 255 is
// the generation-ID marker, other event types mark default-deny domains.
#define GENERATION_MARKER_FAMILY 255
#define GENERATION_ID_EVENT 255
#define GENERATION_MAP_MAX_ENTRIES 65536
// An anonymous struct behind a typedef keeps the complete value in Clang 21's
// BTF even in observation-only hooks (notably integrity) that never read it.
// A named struct here can become an unsized BTF FWD through __array(values).
// This is the same single canonical 16-byte layout, not a second map ABI.
typedef struct {
	struct policy_value policy;
	__u64 generation;
} generation_value;

_Static_assert(sizeof(generation_value) == 16, "generation_value ABI");
_Static_assert(__builtin_offsetof(generation_value, policy) == 0, "generation policy offset");
_Static_assert(__builtin_offsetof(generation_value, generation) == 8, "generation ID offset");

struct generation_policy_map {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, GENERATION_MAP_MAX_ENTRIES);
	__type(key, struct policy_key);
	__type(value, generation_value);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct generation_policy_map);
} active_generation SEC(".maps");

struct policy_snapshot {
	void *map;
	__u64 generation;
	__u8 default_deny;
};

// Called once, BEFORE constructing the hook's large exact key, so its marker
// scratch key's stack storage can be reused. Never reread active_generation
// during a hook: an exact-rule miss and default-deny must use the SAME map.
static __always_inline struct policy_snapshot snapshot_policy(__u64 cgid, __u8 event_type)
{
	__u32 zero = 0;
	struct policy_snapshot snapshot = {};
	snapshot.map = bpf_map_lookup_elem(&active_generation, &zero);
	if (!snapshot.map)
		return snapshot; // legacy mode, until explicitly activated

	struct policy_key marker = {
		.event_type = GENERATION_ID_EVENT,
		.family = GENERATION_MARKER_FAMILY,
	};
	generation_value *value = bpf_map_lookup_elem(snapshot.map, &marker);
	// A published map must have metadata. Corruption fails closed on misses;
	// userspace never publishes such a map and never deletes marker entries.
	if (!value || !value->generation) {
		snapshot.default_deny = DEFAULT_DENY_MODE_DENY;
		return snapshot;
	}
	snapshot.generation = value->generation;
	marker.cgroup_id = cgid;
	marker.event_type = event_type;
	value = bpf_map_lookup_elem(snapshot.map, &marker);
	if (!value) {
		marker.cgroup_id = 0;
		value = bpf_map_lookup_elem(snapshot.map, &marker);
	}
	if (value)
		snapshot.default_deny = value->policy.action;
	return snapshot;
}

static __always_inline struct policy_value *lookup_policy(
		struct policy_snapshot *snapshot, struct policy_key *key)
{
	if (snapshot->map) {
		generation_value *value = bpf_map_lookup_elem(snapshot->map, key);
		if (!value) {
			key->cgroup_id = 0;
			value = bpf_map_lookup_elem(snapshot->map, key);
		}
		return value ? &value->policy : 0;
	}
	struct policy_value *value = bpf_map_lookup_elem(&policy_map, key);
	if (!value) {
		key->cgroup_id = 0;
		value = bpf_map_lookup_elem(&policy_map, key);
	}
	return value;
}

// Lookup the default-deny marking for a cgroup+event type, cgroup-specific
// first then the global (cgroup_id = 0) domain, like the policy map. Returns
// the DEFAULT_DENY_MODE_* byte, or 0 when the domain is not marked.
static __always_inline __u8 lookup_default_deny(struct policy_snapshot *snapshot,
		__u64 cgid, __u8 event_type)
{
	if (snapshot->map)
		return snapshot->default_deny;
	struct default_deny_key ddkey = {
		.cgroup_id = cgid,
		.event_type = event_type,
	};
	__u8 *dd = bpf_map_lookup_elem(&default_deny, &ddkey);
	if (!dd) {
		ddkey.cgroup_id = 0;
		dd = bpf_map_lookup_elem(&default_deny, &ddkey);
	}
	return dd ? *dd : 0;
}

// Unix socket paths whose connects are reported (key: fnv1a of sun_path,
// populated by userspace). Unix connects are far too frequent to report all
// of them, but the container runtime sockets are a classic escape route.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} unix_watch SEC(".maps");

static __always_inline void count_drop(__u8 event_type)
{
	__u32 idx = event_type;
	if (idx >= LSM_EVENT_TYPES)
		return;
	__u64 *n = bpf_map_lookup_elem(&lsm_drops, &idx);
	if (n)
		*n += 1;
}

// Wake the reader now for denials (userspace should hear about a block
// promptly) or once LSM_WAKEUP_BYTES are queued; otherwise queue silently.
static __always_inline __u64 submit_flags(__u8 decision)
{
	if (decision)
		return BPF_RB_FORCE_WAKEUP;
	if (bpf_ringbuf_query(&lsm_events, BPF_RB_AVAIL_DATA) >= LSM_WAKEUP_BYTES)
		return BPF_RB_FORCE_WAKEUP;
	return BPF_RB_NO_WAKEUP;
}

// lost_verdict returns what an LSM hook should return for an operation the
// policy map didn't know and whose event was dropped because the ring was
// full: 0 to allow it, or -EPERM in enforce mode with --on-event-loss=deny.
// The drop itself was already counted in lsm_drops by emit_lsm_event*; this
// only decides the verdict. Every blocking hook calls this on ring-full so a
// flood can never silently convert a would-be denial into an allow.
//
// event_type separates operations whose verdict depends on userspace actually
// evaluating the dropped event (exec, connect, bind, listen, ptrace, mount)
// from audit-only hooks (file, integrity). A dropped audit event must never
// turn an otherwise-allowed operation into a denial, so those allow in every
// mode. With the flag off, all hooks keep their existing allow behaviour.
static __always_inline int lost_verdict(__u8 event_type)
{
	if (event_type == EVENT_TYPE_FILE || event_type == EVENT_TYPE_INTEGRITY)
		return 0;
	__u32 zero = 0;
	struct lsm_config *cfg = bpf_map_lookup_elem(&lsm_cfg, &zero);
	if (cfg && cfg->on_loss == ON_LOSS_DENY && is_enforce_enabled())
		return -1; // -EPERM
	return 0;
}

// Emit an LSM event with hook-specific extras (see warmor_event.aux).
// Returns 1 if the event was queued, 0 if the ring was full (counted in
// lsm_drops).
static __always_inline int emit_lsm_event_aux_generation(
	__u64 generation, __u8 event_type, __u8 decision,
	const char *filename, int filename_len,
	__u64 cgroup_id, __u16 family,
	__u16 remote_port, __u32 remote_addr_v4,
	const __u8 *remote_addr_v6,
	const char *aux, __u64 aux_id)
{
	struct warmor_event *event;

	event = bpf_ringbuf_reserve(&lsm_events, sizeof(*event), 0);
	if (!event) {
		count_drop(event_type);
		return 0;
	}

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();

	event->pid = pid_tgid >> 32;
	event->uid = (__u32)uid_gid;
	event->gid = uid_gid >> 32;
	event->timestamp = bpf_ktime_get_ns();
	event->cgroup_id = cgroup_id;
	event->event_type = event_type;
	event->decision = decision;
	event->remote_port = remote_port;
	event->remote_addr_v4 = remote_addr_v4;
	event->family = family;
	__builtin_memset(event->pad, 0, sizeof(event->pad));

	bpf_get_current_comm(&event->comm, sizeof(event->comm));

	if (filename && filename_len > 0) {
		bpf_probe_read_kernel_str(&event->filename, sizeof(event->filename), filename);
	} else {
		event->filename[0] = 0;
	}

	if (remote_addr_v6) {
		__builtin_memcpy(event->remote_addr_v6, remote_addr_v6, 16);
	} else {
		__builtin_memset(event->remote_addr_v6, 0, 16);
	}

	event->aux[0] = 0;
	if (aux)
		bpf_probe_read_kernel_str(&event->aux, sizeof(event->aux), aux);
	event->aux_id = aux_id;
	event->policy_generation = generation;

	bpf_ringbuf_submit(event, submit_flags(decision));
	return 1;
}

// Emit an LSM event to the ring buffer. Returns 1 if it was queued.
static __always_inline int emit_lsm_event(
	__u8 event_type, __u8 decision,
	const char *filename, int filename_len,
	__u64 cgroup_id, __u16 family,
	__u16 remote_port, __u32 remote_addr_v4,
	const __u8 *remote_addr_v6)
{
	return emit_lsm_event_aux_generation(0, event_type, decision, filename, filename_len, cgroup_id,
				  family, remote_port, remote_addr_v4, remote_addr_v6, 0, 0);
}

static __always_inline int emit_lsm_event_generation(
	__u64 generation, __u8 event_type, __u8 decision,
	const char *filename, int filename_len,
	__u64 cgroup_id, __u16 family,
	__u16 remote_port, __u32 remote_addr_v4,
	const __u8 *remote_addr_v6)
{
	return emit_lsm_event_aux_generation(generation, event_type, decision, filename, filename_len,
		cgroup_id, family, remote_port, remote_addr_v4, remote_addr_v6, 0, 0);
}

// Force BTF type emission for bpf2go -type flag
const struct warmor_event *unused_warmor_event __attribute__((unused));
const struct policy_key *unused_policy_key __attribute__((unused));
const struct policy_value *unused_policy_value __attribute__((unused));
const struct lsm_config *unused_lsm_config __attribute__((unused));
const struct default_deny_key *unused_default_deny_key __attribute__((unused));

#endif /* __WARMOR_LSM_H */
