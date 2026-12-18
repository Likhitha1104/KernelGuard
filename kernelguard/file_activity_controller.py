import argparse
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard filesystem activity monitor"
    )
    parser.add_argument(
        "path",
        help="Directory path to monitor"
    )
    args = parser.parse_args()

    target = Path(args.path).expanduser().resolve()

    if not target.exists() or not target.is_dir():
        parser.error("Please provide an existing directory")

    command = [
        "inotifywait",
        "--monitor",
        "--recursive",
        "--event", "create,modify,delete,close_write,move",
        "--format",
        "[FILE ACTIVITY] EVENT=%e PATH=%w%f",
        str(target)
    ]

    print("[KernelGuard] Starting filesystem activity monitor...")
    print(f"[KernelGuard] Monitoring directory: {target}")
    print("[KernelGuard] Press Ctrl+C to stop.\n")

    try:
        subprocess.run(command, check=True)
    except KeyboardInterrupt:
        print("\n[KernelGuard] File activity monitor stopped.")
    except FileNotFoundError:
        print("[KernelGuard] inotifywait is not installed.", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        print(f"[KernelGuard] Monitor failed: {error}", file=sys.stderr)
        sys.exit(error.returncode)


if __name__ == "__main__":
    main()
