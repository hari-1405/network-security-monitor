import json
from collections import defaultdict
from datetime import datetime


INPUT_FILE = "results/packet_results.json"
OUTPUT_FILE = "results/security_alerts.json"

PORT_SCAN_THRESHOLD = 5


def load_packets():
    """Load packet data from the JSON file."""
    try:
        with open(INPUT_FILE, "r") as file:
            data = json.load(file)

        return data.get("packets", [])

    except FileNotFoundError:
        print(f"Error: {INPUT_FILE} not found.")
        return []

    except json.JSONDecodeError:
        print("Error: Packet JSON file is invalid.")
        return []


def detect_port_scan(packets):
    """
    Detect possible port scanning activity.

    A source IP is considered suspicious when it contacts
    more than PORT_SCAN_THRESHOLD different destination ports.
    """

    ports_by_source = defaultdict(set)

    for packet in packets:
        source_ip = packet.get("source_ip")
        destination_port = packet.get("destination_port")

        if source_ip is None or destination_port is None:
            continue

        ports_by_source[source_ip].add(destination_port)

    alerts = []

    for source_ip, ports in ports_by_source.items():

        if len(ports) >= PORT_SCAN_THRESHOLD:

            alert = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": source_ip,
                "alert_type": "Possible Port Scan",
                "severity": "MEDIUM",
                "unique_ports": len(ports),
                "description": (
                    f"Source IP {source_ip} contacted "
                    f"{len(ports)} different destination ports."
                )
            }

            alerts.append(alert)

    return alerts


def save_alerts(alerts):
    """Save detected alerts to JSON."""

    output = {
        "generated_at": datetime.now().isoformat(),
        "alert_count": len(alerts),
        "alerts": alerts
    }

    with open(OUTPUT_FILE, "w") as file:
        json.dump(output, file, indent=4)


def main():
    print("=" * 60)
    print("                 THREAT DETECTOR")
    print("=" * 60)

    packets = load_packets()

    if not packets:
        print("No packet data available.")
        return

    print(f"Loaded {len(packets)} packets.")
    print("Analyzing traffic...")
    print("-" * 60)

    alerts = detect_port_scan(packets)

    if alerts:

        for alert in alerts:
            print("ALERT DETECTED")
            print(f"Source IP : {alert['source_ip']}")
            print(f"Type      : {alert['alert_type']}")
            print(f"Severity  : {alert['severity']}")
            print(f"Ports     : {alert['unique_ports']}")
            print(f"Details   : {alert['description']}")
            print("-" * 60)

    else:
        print("No suspicious port-scan behavior detected.")

    save_alerts(alerts)

    print(f"Alerts saved to: {OUTPUT_FILE}")
    print("Threat analysis complete.")


if __name__ == "__main__":
    main()
