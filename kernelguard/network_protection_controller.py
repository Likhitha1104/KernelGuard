import argparse
import ipaddress
import socket

LSM_SOCKET_PATH = "/tmp/kernelguard_lsm.sock"


def send_registration(request):
    """Send a network-protection request to the LSM loader."""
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
        description="KernelGuard IPv4 TCP connection protection controller"
    )

    parser.add_argument(
        "ip",
        help="IPv4 destination address to block"
    )

    parser.add_argument(
        "port",
        type=int,
        help="TCP destination port (0 blocks all ports on the address)"
    )

    args = parser.parse_args()

    try:
        destination_ip = str(ipaddress.IPv4Address(args.ip))
    except ipaddress.AddressValueError:
        parser.error("A valid IPv4 destination address is required")

    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535")

    request = f"N:{destination_ip}:{args.port}"

    if not send_registration(request):
        raise SystemExit(
            "[KernelGuard] Could not register network restriction. "
            "Ensure the LSM loader is running."
        )

    port_description = (
        "all ports" if args.port == 0 else f"port {args.port}"
    )

    print(
        f"[KernelGuard] TCP connection protection enabled for "
        f"{destination_ip} ({port_description})",
        flush=True
    )


if __name__ == "__main__":
    main()
