
#include <uapi/linux/ptrace.h>

struct exec_event {
    u32 pid;
    char filename[256];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct exec_event event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;

    bpf_probe_read_user_str(
        &event.filename,
        sizeof(event.filename),
        args->filename
    );

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
