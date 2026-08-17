import unittest

from scanner.port_scanner import get_service_name, scan_port


class TestPortScanner(unittest.TestCase):

    def test_known_service(self):
        self.assertEqual(get_service_name(22), "SSH")
        self.assertEqual(get_service_name(80), "HTTP")
        self.assertEqual(get_service_name(443), "HTTPS")

    def test_unknown_service(self):
        self.assertEqual(get_service_name(12345), "unknown")

    def test_invalid_port(self):
        status, service = scan_port("127.0.0.1", 0)

        self.assertEqual(status, "INVALID PORT")
        self.assertIsNone(service)

    def test_another_invalid_port(self):
        status, service = scan_port("127.0.0.1", 65536)

        self.assertEqual(status, "INVALID PORT")
        self.assertIsNone(service)

    def test_local_port(self):
        status, service = scan_port("127.0.0.1", 1)

        self.assertIn(status, ["OPEN", "CLOSED"])

    def test_invalid_target(self):
        status, service = scan_port("invalid-target-name", 80)

        self.assertEqual(status, "INVALID TARGET")
        self.assertIsNone(service)


if __name__ == "__main__":
    unittest.main()
