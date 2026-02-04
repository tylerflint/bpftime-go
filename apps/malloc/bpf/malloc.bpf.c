// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// Event structure sent to userspace via ring buffer
struct malloc_event {
    __u32 pid;
    __u64 size;
    __u64 timestamp_ns;
    char comm[16];
};

// Ring buffer for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); // 256 KB
} events SEC(".maps");

// Hash map to count malloc calls per PID
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} malloc_count SEC(".maps");

// Uprobe handler for malloc
SEC("uprobe/malloc")
int count_malloc(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 size = PT_REGS_PARM1(ctx);

    // Update per-PID malloc count
    __u64 *count = bpf_map_lookup_elem(&malloc_count, &pid);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 initial = 1;
        bpf_map_update_elem(&malloc_count, &pid, &initial, 0);
    }

    // Reserve space in ring buffer for event
    struct malloc_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    // Fill event data
    event->pid = pid;
    event->size = size;
    event->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // Submit event to ring buffer
    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
