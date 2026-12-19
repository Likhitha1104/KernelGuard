import argparse
import os
from bcc import BPF
from ctypes import Structure, c_uint32, c_uint64, cast, POINTER
from pathlib import Path


class FileEvent(Structure):
    _fields_ = [
        ("pid", c_uint32),
        ("tid", c_uint32),
        ("fd", c_uint32),
        ("bytes_requested", c_uint64),
    ]


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard process-specific file-write monitor"
    )
    parser.add_argument("pid", type=int, help="PID of the process to monitor")
    args = parser.parse_args()

    if args.pid <= 0:
        parser.error("PID must be positive")

    try:
        namespace = os.stat(f"/proc/{args.pid}/ns/pid")
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        parser.error(f"Cannot access PID namespace for process {args.pid}")

    project_dir = Path(__file__).resolve().parents[1]
    ebpf_file = project_dir / "ebpf" / "file_monitor.c"

    print("[KernelGuard] Loading file-write eBPF monitor...")

    bpf = BPF(
        src_file=str(ebpf_file),
        cflags=[
            f"-DTARGET_PID={args.pid}",
            f"-DTARGET_PIDNS_DEV={namespace.st_dev}",
            f"-DTARGET_PIDNS_INO={namespace.st_ino}",
        ]
    )

    def handle_event(cpu, data, size):
        event = cast(data, POINTER(FileEvent)).contents
        if event.pid != args.pid:
            return

        fd_path = Path(f"/proc/{event.pid}/fd/{event.fd}")

        try:
            filename = str(fd_path.resolve(strict=True))
        except (FileNotFoundError, PermissionError, OSError):
            filename = "Unavailable"

        print(
            f"[FILE WRITE] PID={event.pid} "
            f"TID={event.tid} "
            f"FD={event.fd} "
            f"FILE={filename} "
            f"BYTES_REQUESTED={event.bytes_requested}",
            flush=True
        )

    bpf["file_events"].open_perf_buffer(handle_event)

    print(f"[KernelGuard] Monitoring write() calls for PID={args.pid}.")
    print("[KernelGuard] Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        print("\n[KernelGuard] File monitor stopped.")


if __name__ == "__main__":
    main()
