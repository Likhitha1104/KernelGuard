import argparse
import subprocess
import sys
from pathlib import Path


CONTROLLERS = {
    "exec": "controller.py",
    "tcp": "tcp_controller.py",
    "file-activity": "file_activity_controller.py",
    "file-write": "file_controller.py",
    "protect-process": "process_protection_controller.py",
    "block-network": "network_protection_controller.py",
}


def main():
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description="Unified command-line interface for KernelGuard runtime security.",
        epilog=(
            "Examples:\n"
            "  python3 -m kernelguard.cli exec\n"
            "  python3 -m kernelguard.cli tcp\n"
            "  python3 -m kernelguard.cli file-activity /tmp\n"
            "  python3 -m kernelguard.cli file-write 1234 --max-write-bytes 4096\n"
            "  python3 -m kernelguard.cli protect-process 1234\n"
            "  python3 -m kernelguard.cli block-network 192.168.1.10 443"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "command",
        choices=CONTROLLERS,
        help="Security monitoring or protection command",
    )

    arguments = sys.argv[1:]

    if not arguments or arguments[0] in ("-h", "--help"):
        parser.print_help()
        return 0

    parsed = parser.parse_args(arguments[:1])

    project_dir = Path(__file__).resolve().parents[1]
    controller_path = (
        project_dir / "kernelguard" / CONTROLLERS[parsed.command]
    )

    if not controller_path.is_file():
        parser.error(f"Controller not found: {controller_path}")

    command = [
        sys.executable,
        str(controller_path),
        *arguments[1:],
    ]

    try:
        return subprocess.run(command, check=False).returncode
    except OSError as error:
        print(
            f"[KernelGuard] Could not launch {parsed.command}: {error}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
