from bcc import BPF
from ctypes import Structure, c_uint32, c_uint16, cast, POINTER
from socket import inet_ntoa
from pathlib import Path


class TCPEvent(Structure):
    _fields_ = [
        ("pid", c_uint32),
        ("source_port", c_uint16),
        ("destination_port", c_uint16),
        ("destination_ip", c_uint32),
    ]


def handle_event(cpu, data, size):
    event = cast(data, POINTER(TCPEvent)).contents

    destination_ip = inet_ntoa(
        event.destination_ip.to_bytes(4, byteorder="little")
    )

    print(
        f"[TCP CONNECTED] PID={event.pid} "
        f"SRC_PORT={event.source_port} "
        f"DST={destination_ip}:{event.destination_port}",
        flush=True
    )


def main():
    project_dir = Path(__file__).resolve().parents[1]
    ebpf_file = project_dir / "ebpf" / "tcp_monitor.c"

    print("[KernelGuard] Loading TCP eBPF monitor...")

    bpf = BPF(src_file=str(ebpf_file))
    bpf["tcp_events"].open_perf_buffer(handle_event)

    print("[KernelGuard] Monitoring established outgoing IPv4 TCP connections.")
    print("[KernelGuard] Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\n[KernelGuard] TCP monitor stopped.")


if __name__ == "__main__":
    main()
