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

**Note:** The inotify monitor reports filesystem events and paths but does not identify the responsible process or exact write details. The separate eBPF file-write monitor provides process-specific write information.

#### 4. Process-Specific File-Write Monitoring
- eBPF monitoring of the `sys_enter_write` tracepoint.
- Namespace-aware PID and TID identification.
- Filtering write events for a selected process.
- Capture of file descriptor and requested write size.
- Resolution of file descriptors to filenames through `/proc`.
- Real-time event reporting through BPF perf buffers.

#### 5. Security Policy Engine
- Configurable maximum file-write size.
- Detection of writes exceeding the configured byte limit.
- Detection of writes inside restricted directories.
- Multiple policy violations reported for a single event.
- Real-time security alerts integrated with the eBPF file-write monitor.
- Command-line options for configuring security policies.

#### 6. Active File Blocking Using eBPF LSM

- Uses the Linux Security Module hook `lsm/file_permission`.
- Enforces file-write restrictions directly in the kernel.
- Identifies restricted files using device and inode numbers.
- Supports up to 128 registered files.
- Allows multiple restricted file paths through the userspace loader.
- Blocks writes to registered files with `EACCES`.
- Allows writes to unregistered files.
- Removes restrictions when the LSM program is detached.

### Active Blocking Verification

- Successfully blocked writes to two registered files.
- Successfully allowed writes to an unrestricted file.
- Confirmed writes are allowed again after detaching the LSM program.

### Active Blocking Limitations

- Currently supports individual files, not recursive directory restrictions.
- Supports a maximum of 128 registered files.
- Device and inode identification needs additional hardening.
- Automated LSM tests and policy-engine integration are future work.

### Technology Stack
- Python
- eBPF
- BCC (BPF Compiler Collection)
- Linux inotify / inotify-tools
- Ubuntu on WSL2
- libbpf
- Clang / LLVM
- BPF LSM

### Testing
- Process execution monitoring tested on WSL2 Ubuntu.
- TCP connection monitoring tested using a local TCP server and client.
- Filesystem activity monitoring tested with file creation, modification, close-write, file moves, and deletion.
- Process-specific eBPF file-write monitoring tested on WSL2 using a continuous writer process.
- Security policy engine tested with automated tests and live eBPF write events.

### Project Status

Implemented and tested:
- Process execution monitoring.
- TCP connection monitoring.
- Filesystem activity monitoring using inotify.
- Process-specific file-write monitoring using eBPF.
- Security policy evaluation and real-time violation alerts.
- Active file blocking using eBPF LSM (manually tested).

### Planned Features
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
- Verifies normal file writes are allowed by the policy engine.
- Verifies oversized writes trigger security alerts.
- Verifies restricted-directory writes trigger security alerts.
- Verifies multiple policy violations.
- Verifies invalid policy configurations and write sizes.
