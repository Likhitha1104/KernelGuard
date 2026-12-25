import unittest
from unittest.mock import patch, MagicMock

from kernelguard import process_protection_controller as controller


class ProcessProtectionControllerTest(unittest.TestCase):

    @patch.object(controller, "send_registration", return_value=True)
    @patch.object(controller, "process_exists", return_value=True)
    def test_registers_protected_process(
        self, mock_exists, mock_registration
    ):
        with patch("sys.argv", ["controller", "1234"]):
            controller.main()

        mock_registration.assert_called_once_with("P:1234")

    @patch.object(controller, "process_exists", return_value=True)
    def test_rejects_non_positive_target_pid(self, mock_exists):
        with patch("sys.argv", ["controller", "0"]):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)

    @patch.object(controller, "process_exists", return_value=False)
    def test_rejects_nonexistent_target(self, mock_exists):
        with patch("sys.argv", ["controller", "1234"]):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)

    @patch.object(controller, "process_exists", return_value=True)
    def test_rejects_non_positive_sender_pid(self, mock_exists):
        with patch(
            "sys.argv",
            ["controller", "1234", "--allow-sender", "0"]
        ):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)

    @patch.object(controller, "send_registration", return_value=True)
    @patch.object(controller, "process_exists", return_value=True)
    def test_registers_multiple_authorized_senders(
        self, mock_exists, mock_registration
    ):
        with patch(
            "sys.argv",
            [
                "controller",
                "1234",
                "--allow-sender", "2001",
                "--allow-sender", "2002"
            ]
        ):
            controller.main()

        self.assertEqual(
            [call.args[0] for call in mock_registration.call_args_list],
            ["P:1234", "A:1234:2001", "A:1234:2002"]
        )

    @patch.object(controller, "send_registration", return_value=False)
    @patch.object(controller, "process_exists", return_value=True)
    def test_handles_protection_registration_failure(
        self, mock_exists, mock_registration
    ):
        with patch("sys.argv", ["controller", "1234"]):
            with self.assertRaises(SystemExit):
                controller.main()

    @patch.object(controller, "send_registration")
    @patch.object(controller, "process_exists", return_value=True)
    def test_handles_sender_authorization_failure(
        self, mock_exists, mock_registration
    ):
        mock_registration.side_effect = [True, False]

        with patch(
            "sys.argv",
            ["controller", "1234", "--allow-sender", "2001"]
        ):
            with self.assertRaises(SystemExit):
                controller.main()

        self.assertEqual(mock_registration.call_count, 2)

    @patch.object(controller.socket, "socket")
    def test_send_registration_success(self, mock_socket):
        client = MagicMock()
        mock_socket.return_value.__enter__.return_value = client
        client.recv.return_value = b"OK\n"

        self.assertTrue(controller.send_registration("P:1234"))

        client.connect.assert_called_once_with(
            controller.LSM_SOCKET_PATH
        )
        client.sendall.assert_called_once_with(b"P:1234\n")

    @patch.object(controller.socket, "socket")
    def test_send_registration_rejects_error_response(self, mock_socket):
        client = MagicMock()
        mock_socket.return_value.__enter__.return_value = client
        client.recv.return_value = b"ERROR\n"

        self.assertFalse(controller.send_registration("P:1234"))

    @patch.object(controller.socket, "socket")
    def test_send_registration_handles_socket_failure(self, mock_socket):
        mock_socket.side_effect = OSError("Socket unavailable")

        self.assertFalse(controller.send_registration("P:1234"))


if __name__ == "__main__":
    unittest.main()
