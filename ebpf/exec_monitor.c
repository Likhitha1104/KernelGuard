#include <uapi/linux/ptrace.h>

struct exec_event {
    u32 pid;
    u32 tid;
    char filename[256];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct exec_event event = {};

    u64 process_info = bpf_get_current_pid_tgid();

    event.pid = process_info >> 32;
    event.tid = process_info & 0xFFFFFFFF;

    bpf_probe_read_user_str(
        &event.filename,
        sizeof(event.filename),
        args->filename
    );

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
