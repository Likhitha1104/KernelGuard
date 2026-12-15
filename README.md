# KernelGuard
## eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux runtime security monitoring project
that uses eBPF and Python BCC to observe system activity.

### Current Features
- eBPF-based process execution monitoring
- Kernel tracepoint interception for execve
- Python BCC controller for event collection
- Process ID and executable path logging

### Technology Stack
- Python
- eBPF
- BCC (BPF Compiler Collection)
- Linux
- Ubuntu on WSL2

### Project Status
Week 1 - Basic eBPF process execution monitoring implemented.

### Planned Features
- TCP connection monitoring
- File write monitoring
- Process-specific monitoring
- Security policy engine
- Active blocking
- Command-line interface
