// go:build ignore
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Binary structure sent to userspace over the Ring Buffer
struct event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 bytes;
    char comm[16];
    u8 event_type; // 0=READ, 1=WRITE, 2=SEND
};

// Map to send events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// LRU Hash map for temporary PID tracking to naturally expire stale entries
// Maps PID (u32) -> Accumulated bytes (u64) for debugging/tracking if needed.
// For now, we will stream high-value events directly.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, u64);
} pid_tracking_map SEC(".maps");

static __always_inline int handle_io(struct trace_event_raw_sys_exit *ctx, u8 type) {
    long ret = ctx->ret;
    if (ret <= 0) {
        return 0;
    }

    // Filter minimum byte thresholds (matching original bpftrace logic)
    if (type == 0 && ret <= 32768) return 0; // READ > 32KB
    if (type == 1 && ret <= 4096)  return 0; // WRITE > 4KB
    if (type == 2 && ret <= 128)   return 0; // SEND > 128B

    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    struct event_t *e;
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return 0; // Ring buffer full
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid;
    e->bytes = ret;
    e->event_type = type;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_read")
int handle_sys_exit_read(struct trace_event_raw_sys_exit *ctx) {
    return handle_io(ctx, 0);
}

SEC("tracepoint/syscalls/sys_exit_write")
int handle_sys_exit_write(struct trace_event_raw_sys_exit *ctx) {
    return handle_io(ctx, 1);
}

SEC("tracepoint/syscalls/sys_exit_sendmsg")
int handle_sys_exit_sendmsg(struct trace_event_raw_sys_exit *ctx) {
    return handle_io(ctx, 2);
}

SEC("tracepoint/syscalls/sys_exit_sendto")
int handle_sys_exit_sendto(struct trace_event_raw_sys_exit *ctx) {
    return handle_io(ctx, 2);
}
