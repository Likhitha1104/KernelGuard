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


    def test_handles_inotifywait_failure(self):
        project_dir = Path(__file__).resolve().parents[1]
        controller = project_dir / "kernelguard" / "file_activity_controller.py"

        with tempfile.TemporaryDirectory() as directory:
            fake_bin = Path(directory) / "bin"
            fake_bin.mkdir()

            fake_inotifywait = fake_bin / "inotifywait"
            fake_inotifywait.write_text("#!/bin/sh\nexit 7\n")
            fake_inotifywait.chmod(0o755)

            target_directory = Path(directory) / "target"
            target_directory.mkdir()

            result = subprocess.run(
                [sys.executable, str(controller), str(target_directory)],
                capture_output=True,
                text=True,
                env={"PATH": str(fake_bin)}
            )

        self.assertEqual(result.returncode, 7)
        self.assertIn("Monitor failed:", result.stderr)


    def test_handles_missing_inotifywait(self):
        project_dir = Path(__file__).resolve().parents[1]
        controller = project_dir / "kernelguard" / "file_activity_controller.py"

        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(controller), directory],
                capture_output=True,
                text=True,
                env={"PATH": directory}
            )

        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "inotifywait is not installed",
            result.stderr
        )


    def test_rejects_file_instead_of_directory(self):
        project_dir = Path(__file__).resolve().parents[1]
        controller = project_dir / "kernelguard" / "file_activity_controller.py"

        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "test.txt"
            file_path.write_text("not a directory")

            result = subprocess.run(
                [sys.executable, str(controller), str(file_path)],
                capture_output=True,
                text=True
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "Please provide an existing directory",
            result.stderr
        )


    def test_rejects_nonexistent_directory(self):
        project_dir = Path(__file__).resolve().parents[1]
        controller = project_dir / "kernelguard" / "file_activity_controller.py"

        with tempfile.TemporaryDirectory() as directory:
            missing_directory = Path(directory) / "missing"

            result = subprocess.run(
                [sys.executable, str(controller), str(missing_directory)],
                capture_output=True,
                text=True
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "Please provide an existing directory",
            result.stderr
        )


if __name__ == "__main__":
    unittest.main()
