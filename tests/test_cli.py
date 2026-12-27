import sys
import unittest
from unittest.mock import patch, MagicMock

from kernelguard import cli


class KernelGuardCLITest(unittest.TestCase):

    def test_registers_all_six_commands(self):
        expected = {
            "exec": "controller.py",
            "tcp": "tcp_controller.py",
            "file-activity": "file_activity_controller.py",
            "file-write": "file_controller.py",
            "protect-process": "process_protection_controller.py",
            "block-network": "network_protection_controller.py",
        }

        self.assertEqual(cli.CONTROLLERS, expected)

    def test_forwards_arguments_to_file_write_controller(self):
        result = MagicMock()
        result.returncode = 0

        arguments = [
            "cli",
            "file-write",
            "1234",
            "--max-write-bytes",
            "4096",
            "--restricted-path",
            "/tmp/restricted",
        ]

        with patch("sys.argv", arguments):
            with patch.object(cli.subprocess, "run", return_value=result) as mock_run:
                self.assertEqual(cli.main(), 0)

        command = mock_run.call_args.args[0]
        self.assertEqual(command[0], sys.executable)
        self.assertTrue(command[1].endswith("file_controller.py"))
        self.assertEqual(command[2:], arguments[2:])

    def test_forwards_network_arguments(self):
        result = MagicMock()
        result.returncode = 0

        with patch(
            "sys.argv",
            ["cli", "block-network", "192.168.1.10", "443"],
        ):
            with patch.object(cli.subprocess, "run", return_value=result) as mock_run:
                self.assertEqual(cli.main(), 0)

        command = mock_run.call_args.args[0]
        self.assertTrue(command[1].endswith("network_protection_controller.py"))
        self.assertEqual(command[2:], ["192.168.1.10", "443"])

    def test_forwards_controller_help_argument(self):
        result = MagicMock()
        result.returncode = 0

        with patch("sys.argv", ["cli", "file-write", "--help"]):
            with patch.object(
                cli.subprocess, "run", return_value=result
            ) as mock_run:
                self.assertEqual(cli.main(), 0)

        command = mock_run.call_args.args[0]
        self.assertTrue(command[1].endswith("file_controller.py"))
        self.assertEqual(command[2:], ["--help"])

    def test_preserves_controller_exit_status(self):
        result = MagicMock()
        result.returncode = 7

        with patch("sys.argv", ["cli", "tcp"]):
            with patch.object(cli.subprocess, "run", return_value=result):
                self.assertEqual(cli.main(), 7)

    def test_handles_controller_launch_failure(self):
        with patch("sys.argv", ["cli", "exec"]):
            with patch.object(
                cli.subprocess,
                "run",
                side_effect=OSError("Execution failed"),
            ):
                with patch("sys.stderr"):
                    self.assertEqual(cli.main(), 1)

    def test_rejects_unknown_command(self):
        with patch("sys.argv", ["cli", "unknown"]):
            with self.assertRaises(SystemExit) as error:
                cli.main()

        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
