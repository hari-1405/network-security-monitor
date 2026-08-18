import unittest

from detection.threat_detector import detect_port_scan, is_valid_port


class TestThreatDetector(unittest.TestCase):

    def test_port_scan_detected(self):
        packets = [
            {
                "source_ip": "127.0.0.1",
                "destination_port": 20
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 21
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 22
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 23
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 25
            }
        ]

        alerts = detect_port_scan(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["alert_type"],
            "Possible Port Scan"
        )
        self.assertEqual(
            alerts[0]["unique_ports"],
            5
        )

    def test_normal_traffic(self):
        packets = [
            {
                "source_ip": "127.0.0.1",
                "destination_port": 443
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 443
            }
        ]

        alerts = detect_port_scan(packets)

        self.assertEqual(len(alerts), 0)

    def test_valid_port(self):
        self.assertTrue(is_valid_port(80))
        self.assertTrue(is_valid_port(443))
        self.assertTrue(is_valid_port("8080"))

    def test_invalid_port(self):
        self.assertFalse(is_valid_port(0))
        self.assertFalse(is_valid_port(65536))
        self.assertFalse(is_valid_port("invalid"))
        self.assertFalse(is_valid_port(None))

    def test_invalid_ports_are_ignored(self):
        packets = [
            {
                "source_ip": "127.0.0.1",
                "destination_port": 20
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 21
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 22
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 23
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": "invalid"
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": 0
            }
        ]

        alerts = detect_port_scan(packets)

        self.assertEqual(len(alerts), 0)

    def test_string_ports_are_accepted(self):
        packets = [
            {
                "source_ip": "127.0.0.1",
                "destination_port": "20"
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": "21"
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": "22"
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": "23"
            },
            {
                "source_ip": "127.0.0.1",
                "destination_port": "25"
            }
        ]

        alerts = detect_port_scan(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["unique_ports"],
            5
        )


if __name__ == "__main__":
    unittest.main()
