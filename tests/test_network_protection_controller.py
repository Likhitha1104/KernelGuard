import unittest
from unittest.mock import patch, MagicMock

from kernelguard import network_protection_controller as controller


class NetworkProtectionControllerTest(unittest.TestCase):

    @patch.object(controller, "send_registration", return_value=True)
    def test_registers_specific_ipv4_destination(self, mock_registration):
        with patch(
            "sys.argv", ["controller", "192.168.1.10", "443"]
        ):
            controller.main()

        mock_registration.assert_called_once_with(
            "N:192.168.1.10:443"
        )

    @patch.object(controller, "send_registration", return_value=True)
    def test_registers_all_ports_for_ipv4_destination(
        self, mock_registration
    ):
        with patch("sys.argv", ["controller", "10.0.0.5", "0"]):
            controller.main()

        mock_registration.assert_called_once_with("N:10.0.0.5:0")

    @patch.object(controller, "send_registration")
    def test_rejects_invalid_ipv4_address(self, mock_registration):
        with patch("sys.argv", ["controller", "999.1.1.1", "443"]):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)
        mock_registration.assert_not_called()

    @patch.object(controller, "send_registration")
    def test_rejects_hostname_instead_of_ipv4(self, mock_registration):
        with patch("sys.argv", ["controller", "example.com", "443"]):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)
        mock_registration.assert_not_called()

    @patch.object(controller, "send_registration")
    def test_rejects_negative_port(self, mock_registration):
        with patch("sys.argv", ["controller", "192.168.1.10", "-1"]):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)
        mock_registration.assert_not_called()

    @patch.object(controller, "send_registration")
    def test_rejects_port_above_65535(self, mock_registration):
        with patch(
            "sys.argv", ["controller", "192.168.1.10", "65536"]
        ):
            with self.assertRaises(SystemExit) as error:
                controller.main()

        self.assertEqual(error.exception.code, 2)
        mock_registration.assert_not_called()

    @patch.object(controller, "send_registration", return_value=False)
    def test_handles_registration_failure(self, mock_registration):
        with patch(
            "sys.argv", ["controller", "192.168.1.10", "443"]
        ):
            with self.assertRaises(SystemExit):
                controller.main()

        mock_registration.assert_called_once_with(
            "N:192.168.1.10:443"
        )

    @patch.object(controller.socket, "socket")
    def test_send_registration_success(self, mock_socket):
        client = MagicMock()
        mock_socket.return_value.__enter__.return_value = client
        client.recv.return_value = b"OK\n"

        self.assertTrue(
            controller.send_registration("N:192.168.1.10:443")
        )

        client.connect.assert_called_once_with(
            controller.LSM_SOCKET_PATH
        )
        client.sendall.assert_called_once_with(
            b"N:192.168.1.10:443\n"
        )

    @patch.object(controller.socket, "socket")
    def test_send_registration_rejects_error_response(self, mock_socket):
        client = MagicMock()
        mock_socket.return_value.__enter__.return_value = client
        client.recv.return_value = b"ERROR\n"

        self.assertFalse(
            controller.send_registration("N:192.168.1.10:443")
        )

    @patch.object(controller.socket, "socket")
    def test_send_registration_handles_socket_failure(self, mock_socket):
        mock_socket.side_effect = OSError("Socket unavailable")

        self.assertFalse(
            controller.send_registration("N:192.168.1.10:443")
        )


if __name__ == "__main__":
    unittest.main()
