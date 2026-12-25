import argparse
import os
import socket

LSM_SOCKET_PATH = "/tmp/kernelguard_lsm.sock"


def process_exists(pid):
    """Check whether a process currently exists."""
    return os.path.exists(f"/proc/{pid}/stat")


def send_registration(request):
    """Send a process-protection request to the LSM loader."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(LSM_SOCKET_PATH)
            client.sendall(request.encode("ascii") + b"\n")
            response = client.recv(16)

        return response == b"OK\n"

    except OSError as error:
        print(
            f"[KernelGuard] LSM registration failed: {error}",
            flush=True
        )
        return False


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard process termination protection controller"
    )

    parser.add_argument(
        "pid",
        type=int,
        help="PID of the process to protect"
    )

    parser.add_argument(
        "--allow-sender",
        type=int,
        action="append",
        default=[],
        metavar="PID",
        help="Allow a sender PID to terminate the protected process; repeatable"
    )

    args = parser.parse_args()

    if args.pid <= 0:
        parser.error("Target PID must be positive")

    if not process_exists(args.pid):
        parser.error(f"Target process PID={args.pid} does not exist")

    for sender_pid in args.allow_sender:
        if sender_pid <= 0:
            parser.error("Sender PIDs must be positive")

        if not process_exists(sender_pid):
            parser.error(f"Sender process PID={sender_pid} does not exist")

    if not send_registration(f"P:{args.pid}"):
        raise SystemExit(
            "[KernelGuard] Could not register protected process. "
            "Ensure the LSM loader is running."
        )

    print(
        f"[KernelGuard] Termination protection enabled for PID={args.pid}",
        flush=True
    )

    for sender_pid in args.allow_sender:
        if not send_registration(f"A:{args.pid}:{sender_pid}"):
            raise SystemExit(
                f"[KernelGuard] Could not authorize sender PID={sender_pid}"
            )

        print(
            f"[KernelGuard] Authorized sender PID={sender_pid}",
            flush=True
        )


if __name__ == "__main__":
    main()
