import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


class FileActivityControllerTest(unittest.TestCase):

    def read_until(self, process, condition, timeout=10):
        output = ""
        deadline = time.monotonic() + timeout

        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)

            while time.monotonic() < deadline:
                events = selector.select(deadline - time.monotonic())

                if not events:
                    break

                chunk = os.read(process.stdout.fileno(), 4096).decode(
                    "utf-8", errors="replace"
                )

                if not chunk:
                    break

                output += chunk

                if condition(output):
                    return output

        self.fail("Expected filesystem events were not received:\\n" + output)

    def test_create_modify_close_write_move_delete(self):
        project_dir = Path(__file__).resolve().parents[1]
        controller = project_dir / "kernelguard" / "file_activity_controller.py"

        with tempfile.TemporaryDirectory() as directory:
            process = subprocess.Popen(
                [sys.executable, "-u", str(controller), directory],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True
            )

            try:
                self.read_until(
                    process,
                    lambda output: "Watches established." in output
                )

                test_file = Path(directory) / "test.txt"
                renamed_file = Path(directory) / "renamed_test.txt"

                test_file.write_text("KernelGuard test\n")
                test_file.rename(renamed_file)
                renamed_file.unlink()

                expected_events = (
                    "CREATE",
                    "MODIFY",
                    "CLOSE_WRITE",
                    "MOVED_FROM",
                    "MOVED_TO",
                    "DELETE"
                )

                output = self.read_until(
                    process,
                    lambda text: all(
                        f"EVENT={event}" in text
                        for event in expected_events
                    )
                )

                for event in expected_events:
                    self.assertIn(f"EVENT={event}", output)

            finally:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass

                process.wait(timeout=5)
                process.stdout.close()


if __name__ == "__main__":
    unittest.main()
