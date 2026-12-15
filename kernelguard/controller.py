
from bcc import BPF
from ctypes import Structure, c_uint32, c_char, cast, POINTER
from pathlib import Path


class ExecEvent(Structure):
    _fields_ = [
        ("pid", c_uint32),
        ("tid", c_uint32),
        ("filename", c_char * 256),
    ]


def handle_event(cpu, data, size):
    event = cast(data, POINTER(ExecEvent)).contents

    filename = event.filename.decode(
        "utf-8", errors="replace"
    )

    print(
        f"[EXEC] PID={event.pid} TID={event.tid} FILE={filename}",
        flush=True
    )


def main():
    project_dir = Path(__file__).resolve().parents[1]
    ebpf_file = project_dir / "ebpf" / "exec_monitor.c"

    print("[KernelGuard] Loading eBPF program...")

    bpf = BPF(src_file=str(ebpf_file))
    bpf["events"].open_perf_buffer(handle_event)

    print("[KernelGuard] Monitoring process execution.")
    print("[KernelGuard] Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\n[KernelGuard] Monitor stopped.")


if __name__ == "__main__":
    main()
