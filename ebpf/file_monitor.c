/* Experimental: process-specific write monitoring using namespace-aware PIDs. */
#include <uapi/linux/ptrace.h>

struct file_event {
    u32 pid;
    u32 tid;
    u32 fd;
    u64 bytes_requested;
};

BPF_PERF_OUTPUT(file_events);

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    struct bpf_pidns_info ns = {};

    long result = bpf_get_ns_current_pid_tgid(
        TARGET_PIDNS_DEV, TARGET_PIDNS_INO, &ns, sizeof(ns)
    );

    if (result != 0)
        return 0;

    if (ns.tgid != TARGET_PID)
        return 0;

    struct file_event event = {};

    event.pid = ns.tgid;
    event.tid = ns.pid;
    event.fd = args->fd;
    event.bytes_requested = args->count;

    file_events.perf_submit(args, &event, sizeof(event));

    return 0;
}
