#define IPPROTO_TCP 6
#define AF_INET 2
#include <uapi/linux/ptrace.h>

struct tcp_event {
    u32 pid;
    u16 source_port;
    u16 destination_port;
    u32 destination_ip;
};

BPF_PERF_OUTPUT(tcp_events);

TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != IPPROTO_TCP)
        return 0;

    if (args->family != AF_INET)
        return 0;

    // Only report newly established TCP connections.
    if (args->oldstate != 2 || args->newstate != 1)
        return 0;

    struct tcp_event event = {};

    u64 process_info = bpf_get_current_pid_tgid();

    event.pid = process_info >> 32;
    event.source_port = args->sport;
    event.destination_port = args->dport;

    bpf_probe_read_kernel(
        &event.destination_ip,
        sizeof(event.destination_ip),
        args->daddr
    );

    tcp_events.perf_submit(args, &event, sizeof(event));

    return 0;
}
