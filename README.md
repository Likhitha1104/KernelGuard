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

#### 6. Active File and Directory Blocking Using eBPF LSM

- Uses the Linux Security Module hook `lsm/file_permission`.
- Enforces file-write restrictions directly in the kernel.
- Identifies restricted files and directories using device and inode numbers.
- Supports up to 128 registered files and 128 registered directories.
- Allows multiple file and directory paths through the userspace loader.
- Blocks writes to registered files and files beneath registered directories with `EACCES`.
- Allows writes outside registered restrictions.
- Removes restrictions when the LSM program is detached.

#### 7. Process Termination Protection Using eBPF LSM

- Uses the Linux Security Module hook `lsm/task_kill`.
- Protects selected processes from unauthorized `SIGTERM` and `SIGKILL` signals.
- Identifies processes using PID and process start time to reduce PID-reuse errors.
- Performs PID translation using the sender's PID namespace.
- Supports process-specific sender authorization.
- Allows explicitly authorized sender processes to terminate a protected process.
- Preserves a root-user emergency override.
- Registers protected processes and authorized senders through a Unix domain socket userspace loader.
- Includes a Python command-line controller for process registration.

#### 8. Active Network Connection Blocking Using eBPF LSM

- Uses the `lsm/socket_connect` Linux Security Module hook.
- Blocks outgoing IPv4 TCP connections to registered destinations.
- Supports exact IPv4 address and TCP port restrictions.
- Supports port `0` as a wildcard to block all TCP ports on an IPv4 address.
- Registers restrictions through the Unix domain socket loader.
- Includes a Python command-line controller.
- Returns `EPERM` for blocked connection attempts.
- Allows unrestricted destinations.
- IPv6 and UDP are not currently supported.

Example:

```bash
sudo python3 kernelguard/network_protection_controller.py 192.168.1.10 443
sudo python3 kernelguard/network_protection_controller.py 192.168.1.10 0
```

### LSM Verification

- Successfully blocked writes to registered files.
- Successfully blocked writes beneath a registered directory.
- Successfully allowed writes to unrestricted locations.
- Confirmed file and directory restrictions are removed after detaching the LSM program.
- Successfully blocked unauthorized `SIGTERM` and `SIGKILL` signals.
- Successfully allowed termination by an authorized sender.
- Verified the root-user emergency override.
- Verified exact IPv4 TCP destination blocking with `EPERM`.
- Verified unrestricted connection attempts remain allowed.
- Verified wildcard blocking across multiple TCP ports.

### LSM Limitations

- File and directory restrictions use device and inode identification.
- Process protection currently targets `SIGTERM` and `SIGKILL`.
- Process identity or PID namespace resolution failures use fail-open behavior, allowing the signal.
- Root can bypass process termination protection as an emergency override.
- Network blocking currently supports IPv4 TCP only; IPv6 and UDP are not supported.
- Automated tests cover the Python controllers and policy engine; kernel-level LSM behavior is currently validated through manual runtime tests.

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
- Active file and directory blocking using eBPF LSM (manually tested).
- Process termination protection using eBPF LSM (manually tested).
- Active IPv4 TCP connection blocking using eBPF LSM (manually tested).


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
- Verifies process protection registration and sender authorization.
- Verifies invalid process and sender PIDs.
- Verifies registration failures and Unix socket communication errors.
- Verifies IPv4 address and TCP port validation.
- Verifies exact-port and wildcard network restriction registration.

### Unified Command-Line Interface

Run KernelGuard commands from the project root:

```bash
python3 -m kernelguard.cli --help
```

Available commands:

| Command | Purpose |
|---|---|
| `exec` | Process execution monitoring |
| `tcp` | TCP connection monitoring |
| `file-activity PATH` | Filesystem activity monitoring |
| `file-write PID` | Process-specific file-write monitoring |
| `protect-process PID` | Process termination protection |
| `block-network IP PORT` | IPv4 TCP connection blocking |

Examples:

```bash
python3 -m kernelguard.cli exec
python3 -m kernelguard.cli tcp
python3 -m kernelguard.cli file-activity /tmp
sudo python3 -m kernelguard.cli file-write 1234 --max-write-bytes 4096
sudo python3 -m kernelguard.cli protect-process 1234
sudo python3 -m kernelguard.cli block-network 192.168.1.10 443
```

Use `--help` after a command to view its arguments. The LSM-based protection commands require the KernelGuard LSM loader to be running separately.

The automated CLI tests verify command registration, argument forwarding, controller-specific help, exit-status handling, and launch failures.
