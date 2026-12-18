# KernelGuard
## eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux runtime security monitoring project that uses eBPF, Python BCC, and Linux filesystem notification mechanisms to observe system activity.

### Implemented Features

#### 1. Process Execution Monitoring
- eBPF monitoring of process execution through the `sys_enter_execve` tracepoint.
- Process ID (PID) and Thread ID (TID) capture.
- Executable filename logging.
- Real-time event reporting through BPF perf buffers.

#### 2. TCP Connection Monitoring
- TCP connection state monitoring using `inet_sock_set_state`.
- Detection of established outgoing IPv4 TCP connections.
- Capture of process ID, TCP source port, destination IP, and destination port.

#### 3. Filesystem Activity Monitoring
- Linux inotify-based filesystem activity monitoring.
- Detection of file creation, modification, deletion, close-write, and move events.
- Recursive directory monitoring.
- Python controller for real-time event reporting.

**Note:** The inotify monitor reports filesystem events and paths. It does not capture the responsible process PID/TID, file descriptor, or exact bytes written. Process-specific file-write monitoring through eBPF remains under investigation.

### Technology Stack
- Python
- eBPF
- BCC (BPF Compiler Collection)
- Linux inotify / inotify-tools
- Ubuntu on WSL2

### Testing
- Process execution monitoring tested on WSL2 Ubuntu.
- TCP connection monitoring tested using a local TCP server and client.
- Filesystem activity monitoring tested with file creation, modification, close-write, file moves, and deletion.

### Project Status

Implemented and tested:
- Process execution monitoring.
- TCP connection monitoring.
- Filesystem activity monitoring using inotify.

Under investigation:
- Process-specific file-write monitoring using eBPF.

### Planned Features
- Security policy engine.
- Active blocking.
- Command-line interface.

### Automated Tests

Run the test suite from the project root:

```bash
python3 -m unittest discover -s tests -v
```

Current automated coverage:
- Verifies filesystem creation events.
- Verifies filesystem modification events.
- Verifies close-write events.
- Verifies filesystem move events (`MOVED_FROM` and `MOVED_TO`).
- Verifies filesystem deletion events.
