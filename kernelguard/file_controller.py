import argparse
import os
import socket
from bcc import BPF
from ctypes import Structure, c_uint32, c_uint64, cast, POINTER
from pathlib import Path

try:
    from .policy_engine import PolicyEngine
except ImportError:
    from policy_engine import PolicyEngine


LSM_SOCKET_PATH = "/tmp/kernelguard_lsm.sock"


def register_with_lsm(filename):
    """Request that the LSM loader block writes to a file."""
    if "\n" in filename or "\r" in filename:
        return False

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(LSM_SOCKET_PATH)
            client.sendall(filename.encode() + b"\n")
            response = client.recv(16)

        return response == b"OK\n"

    except OSError as error:
        print(
            f"[KernelGuard] LSM registration failed for {filename}: {error}",
            flush=True
        )
        return False


def register_directory_with_lsm(directory):
    """Register a directory so the LSM blocks writes beneath it."""
    directory = os.fspath(directory)

    if "\n" in directory or "\r" in directory:
        return False

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(LSM_SOCKET_PATH)
            client.sendall(b"D:" + os.fsencode(directory) + b"\n")
            response = client.recv(16)

        return response == b"OK\n"

    except OSError as error:
        print(
            f"[KernelGuard] LSM directory registration failed for {directory}: {error}",
            flush=True
        )
        return False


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
    parser.add_argument(
        "--max-write-bytes",
        type=int,
        default=1048576,
        help="Maximum permitted write size (default: 1048576)"
    )
    parser.add_argument(
        "--restricted-path",
        action="append",
        default=[],
        help="Restricted directory; can be specified multiple times"
    )

    args = parser.parse_args()

    if args.pid <= 0:
        parser.error("PID must be positive")

    if args.max_write_bytes <= 0:
        parser.error("Maximum write size must be positive")

    try:
        namespace = os.stat(f"/proc/{args.pid}/ns/pid")
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        parser.error(f"Cannot access PID namespace for process {args.pid}")

    canonical_restricted_paths = []

    for restricted_path in args.restricted_path:
        try:
            resolved_path = Path(restricted_path).resolve(strict=True)
        except (FileNotFoundError, PermissionError, OSError) as error:
            parser.error(f"Invalid restricted path {restricted_path}: {error}")

        if not resolved_path.is_dir():
            parser.error(f"Restricted path is not a directory: {resolved_path}")

        canonical_restricted_paths.append(str(resolved_path))

    policy_engine = PolicyEngine(
        max_write_bytes=args.max_write_bytes,
        restricted_paths=canonical_restricted_paths
    )

    for directory in canonical_restricted_paths:
        if not register_directory_with_lsm(directory):
            raise RuntimeError(
                f"Could not register restricted directory with LSM: {directory}. "
                "Ensure the LSM loader is running."
            )

        print(
            f"[KernelGuard] LSM directory blocking enabled for: {directory}",
            flush=True
        )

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

    registered_files = set()

    def handle_event(cpu, data, size):
        event = cast(data, POINTER(FileEvent)).contents

        if event.pid != args.pid:
            return

        fd_path = Path(f"/proc/{event.pid}/fd/{event.fd}")

        try:
            filename = str(fd_path.resolve(strict=True))
        except (FileNotFoundError, PermissionError, OSError):
            filename = "Unavailable"

        event_data = {
            "pid": event.pid,
            "filename": filename,
            "bytes_requested": event.bytes_requested
        }

        print(
            f"[FILE WRITE] PID={event.pid} "
            f"TID={event.tid} "
            f"FD={event.fd} "
            f"FILE={filename} "
            f"BYTES_REQUESTED={event.bytes_requested}",
            flush=True
        )

        alerts = policy_engine.evaluate(event_data)

        for alert in alerts:
            print(
                f"[SECURITY ALERT] RULE={alert.rule} "
                f"PID={alert.pid} "
                f"FILE={alert.filename} "
                f"BYTES_REQUESTED={alert.bytes_requested} "
                f"MESSAGE={alert.message}",
                flush=True
            )

            if alert.rule == "RESTRICTED_DIRECTORY":
                if filename == "Unavailable":
                    continue

                if filename not in registered_files:
                    if register_with_lsm(filename):
                        registered_files.add(filename)
                        print(
                            f"[KernelGuard] LSM blocking enabled for: {filename}",
                            flush=True
                        )
                    else:
                        print(
                            f"[KernelGuard] Could not enable LSM blocking for: {filename}",
                            flush=True
                        )

    bpf["file_events"].open_perf_buffer(handle_event)

    print(f"[KernelGuard] Monitoring write() calls for PID={args.pid}.")
    print(f"[KernelGuard] Maximum write size: {args.max_write_bytes} bytes.")
    print(f"[KernelGuard] Restricted paths: {args.restricted_path}")
    print("[KernelGuard] Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        print("\n[KernelGuard] File monitor stopped.")


if __name__ == "__main__":
    main()
