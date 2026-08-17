import unittest

from detection.threat_detector import detect_port_scan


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


if __name__ == "__main__":
    unittest.main()
