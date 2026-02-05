// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define MAX_FILENAME_LEN 256

// Event structure sent to userspace via ring buffer
struct openat_event {
    __u32 pid;
    __u32 uid;
    __s32 dfd;
    __s32 flags;
    __u64 timestamp_ns;
    char comm[16];
    char filename[MAX_FILENAME_LEN];
};

// Ring buffer for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); // 256 KB
} events SEC(".maps");

// Hash map to count openat calls per PID
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} openat_count SEC(".maps");

// Tracepoint handler for sys_enter_openat
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    // Extract openat arguments from tracepoint context
    // openat(int dfd, const char *filename, int flags, umode_t mode)
    int dfd = (int)ctx->args[0];
    const char *filename = (const char *)ctx->args[1];
    int flags = (int)ctx->args[2];

    // Update per-PID openat count
    __u64 *count = bpf_map_lookup_elem(&openat_count, &pid);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 initial = 1;
        bpf_map_update_elem(&openat_count, &pid, &initial, 0);
    }

    // Reserve space in ring buffer for event
    struct openat_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    // Fill event data
    event->pid = pid;
    event->uid = uid;
    event->dfd = dfd;
    event->flags = flags;
    event->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // Read filename from userspace
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), filename);

    // Submit event to ring buffer
    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
