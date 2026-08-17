from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import json
import os


def analyze_packet(packet):
    """
    Extract useful information from a captured packet.
    """

    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]

    source_ip = ip_layer.src
    destination_ip = ip_layer.dst

    protocol = "OTHER"
    source_port = None
    destination_port = None

    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    timestamp = datetime.now().isoformat()

    packet_data = {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port
    }

    print(
        f"[{timestamp}] "
        f"{source_ip}:{source_port} -> "
        f"{destination_ip}:{destination_port} "
        f"| Protocol: {protocol}"
    )

    return packet_data


def start_capture(packet_count=20):
    """
    Capture packets and save the results to JSON.
    """

    print("=" * 70)
    print("                 NETWORK PACKET ANALYZER")
    print("=" * 70)

    print(f"Capturing {packet_count} packets...")
    print("Generate some network traffic while capture is running.")
    print("-" * 70)

    captured_packets = []

    def packet_handler(packet):
        packet_data = analyze_packet(packet)

        if packet_data is not None:
            captured_packets.append(packet_data)

    sniff(
        prn=packet_handler,
        count=packet_count,
        store=False
    )

    os.makedirs("results", exist_ok=True)

    output = {
        "capture_time": datetime.now().isoformat(),
        "packet_count": len(captured_packets),
        "packets": captured_packets
    }

    with open("results/packet_results.json", "w") as file:
        json.dump(output, file, indent=4)

    print("-" * 70)
    print("Packet capture complete.")
    print(f"Packets saved: {len(captured_packets)}")
    print("Results saved to: results/packet_results.json")


if __name__ == "__main__":
    start_capture(20)
