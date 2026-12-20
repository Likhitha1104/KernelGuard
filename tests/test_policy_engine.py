import tempfile
import unittest
from pathlib import Path

from kernelguard.policy_engine import PolicyEngine


class PolicyEngineTest(unittest.TestCase):

    def test_allows_normal_write(self):
        engine = PolicyEngine(max_write_bytes=1024)

        event = {
            "pid": 1001,
            "filename": "/tmp/normal.txt",
            "bytes_requested": 100
        }

        self.assertEqual(engine.evaluate(event), [])

    def test_detects_large_write(self):
        engine = PolicyEngine(max_write_bytes=1024)

        event = {
            "pid": 1001,
            "filename": "/tmp/large.txt",
            "bytes_requested": 2048
        }

        alerts = engine.evaluate(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, "LARGE_WRITE")

    def test_detects_restricted_directory_write(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = PolicyEngine(restricted_paths=[directory])

            event = {
                "pid": 1001,
                "filename": str(Path(directory) / "secret.txt"),
                "bytes_requested": 100
            }

            alerts = engine.evaluate(event)

            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].rule, "RESTRICTED_DIRECTORY")

    def test_detects_multiple_policy_violations(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = PolicyEngine(
                max_write_bytes=100,
                restricted_paths=[directory]
            )

            event = {
                "pid": 1001,
                "filename": str(Path(directory) / "secret.txt"),
                "bytes_requested": 500
            }

            alerts = engine.evaluate(event)

            self.assertEqual(len(alerts), 2)
            self.assertEqual(
                {alert.rule for alert in alerts},
                {"LARGE_WRITE", "RESTRICTED_DIRECTORY"}
            )

    def test_rejects_negative_write_size(self):
        engine = PolicyEngine()

        event = {
            "pid": 1001,
            "filename": "/tmp/test.txt",
            "bytes_requested": -1
        }

        with self.assertRaises(ValueError):
            engine.evaluate(event)

    def test_rejects_invalid_write_limit(self):
        with self.assertRaises(ValueError):
            PolicyEngine(max_write_bytes=0)


if __name__ == "__main__":
    unittest.main()
