import socket
import json
from datetime import datetime


def get_service_name(port):
    """
    Return a common service name for a TCP port.
    """

    common_services = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        8080: "HTTP-ALT",
        8443: "HTTPS-ALT",
    }

    return common_services.get(port, "unknown")


def scan_port(target, port):
    """
    Check whether a TCP port is open.

    Returns:
        ("OPEN", service)
        ("CLOSED", None)
        ("INVALID PORT", None)
        ("INVALID TARGET", None)
        ("ERROR", None)
    """

    # Validate port before creating the socket
    if not 1 <= port <= 65535:
        return "INVALID PORT", None

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)

            result = sock.connect_ex((target, port))

            if result == 0:
                service = get_service_name(port)
                return "OPEN", service

            return "CLOSED", None

    except socket.gaierror:
        return "INVALID TARGET", None

    except OSError:
        return "ERROR", None


def main():
    print("=" * 50)
    print("              NETWORK PORT SCANNER")
    print("=" * 50)

    target = input("Enter target IP: ").strip()

    try:
        start_port = int(input("Enter start port: "))
        end_port = int(input("Enter end port: "))
    except ValueError:
        print("Error: Ports must be numbers.")
        return

    if not 1 <= start_port <= 65535:
        print("Error: Start port must be between 1 and 65535.")
        return

    if not 1 <= end_port <= 65535:
        print("Error: End port must be between 1 and 65535.")
        return

    if start_port > end_port:
        print("Error: Start port must be less than or equal to end port.")
        return

    print()
    print(f"Scanning target: {target}")
    print(f"Port range: {start_port}-{end_port}")
    print("-" * 50)

    results = []

    print(f"{'PORT':<10}{'STATE':<15}{'SERVICE'}")
    print("-" * 50)

    for port in range(start_port, end_port + 1):

        status, service = scan_port(target, port)

        result = {
            "port": port,
            "state": status,
            "service": service
        }

        results.append(result)

        if status == "OPEN":
            print(f"{port:<10}{status:<15}{service}")

    output = {
        "target": target,
        "start_port": start_port,
        "end_port": end_port,
        "timestamp": datetime.now().isoformat(),
        "results": results
    }

    with open("results/scan_results.json", "w") as file:
        json.dump(output, file, indent=4)

    print("-" * 50)
    print(f"Scan complete. {len(results)} ports scanned.")
    print("Results saved to: results/scan_results.json")


if __name__ == "__main__":
    main()
