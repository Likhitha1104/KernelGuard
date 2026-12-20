from dataclasses import dataclass
from pathlib import Path


@dataclass
class PolicyAlert:
    rule: str
    message: str
    pid: int
    filename: str
    bytes_requested: int


class PolicyEngine:
    def __init__(self, max_write_bytes=1048576, restricted_paths=None):
        if max_write_bytes <= 0:
            raise ValueError("Maximum write size must be positive")

        self.max_write_bytes = max_write_bytes
        self.restricted_paths = [
            Path(path).resolve()
            for path in (restricted_paths or [])
        ]

    def evaluate(self, event):
        alerts = []

        pid = event["pid"]
        filename = str(event["filename"])
        bytes_requested = event["bytes_requested"]

        if bytes_requested < 0:
            raise ValueError("Write size cannot be negative")

        if bytes_requested > self.max_write_bytes:
            alerts.append(
                PolicyAlert(
                    rule="LARGE_WRITE",
                    message=(
                        f"Write of {bytes_requested} bytes exceeds "
                        f"the configured limit of {self.max_write_bytes} bytes"
                    ),
                    pid=pid,
                    filename=filename,
                    bytes_requested=bytes_requested
                )
            )

        target = Path(filename).resolve()

        for restricted_path in self.restricted_paths:
            try:
                target.relative_to(restricted_path)
            except ValueError:
                continue

            alerts.append(
                PolicyAlert(
                    rule="RESTRICTED_DIRECTORY",
                    message=f"Write detected inside restricted directory: {restricted_path}",
                    pid=pid,
                    filename=filename,
                    bytes_requested=bytes_requested
                )
            )
            break

        return alerts
