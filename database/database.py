import sqlite3
import json
import os


DATABASE_FILE = "results/security_monitor.db"


def create_database():
    """Create a fresh database structure."""

    os.makedirs("results", exist_ok=True)

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    # Port scan results
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            state TEXT NOT NULL,
            service TEXT,
            timestamp TEXT NOT NULL
        )
    """)

    # Captured packets
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            protocol TEXT NOT NULL,
            source_port INTEGER,
            destination_port INTEGER
        )
    """)

    # Security alerts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            unique_ports INTEGER,
            description TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def clear_database():
    """
    Remove old imported records.

    The JSON files represent the current scan/capture,
    so we rebuild the database from those files.
    """

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM scan_results")
    cursor.execute("DELETE FROM packets")
    cursor.execute("DELETE FROM alerts")

    connection.commit()
    connection.close()

    print("Old database records cleared.")


def insert_scan_results():
    """Import the current scan JSON."""

    input_file = "results/scan_results.json"

    if not os.path.exists(input_file):
        print("Scan results file not found.")
        return

    with open(input_file, "r") as file:
        data = json.load(file)

    target_ip = data.get("target")
    timestamp = data.get("timestamp")
    results = data.get("results", [])

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    for result in results:
        cursor.execute("""
            INSERT INTO scan_results
            (
                target_ip,
                port,
                state,
                service,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            target_ip,
            result.get("port"),
            result.get("state"),
            result.get("service"),
            timestamp
        ))

    connection.commit()
    connection.close()

    print(f"Inserted {len(results)} scan results.")


def insert_packets():
    """Import the current packet capture JSON."""

    input_file = "results/packet_results.json"

    if not os.path.exists(input_file):
        print("Packet results file not found.")
        return

    with open(input_file, "r") as file:
        data = json.load(file)

    packets = data.get("packets", [])

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    for packet in packets:
        cursor.execute("""
            INSERT INTO packets
            (
                timestamp,
                source_ip,
                destination_ip,
                protocol,
                source_port,
                destination_port
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            packet.get("timestamp"),
            packet.get("source_ip"),
            packet.get("destination_ip"),
            packet.get("protocol"),
            packet.get("source_port"),
            packet.get("destination_port")
        ))

    connection.commit()
    connection.close()

    print(f"Inserted {len(packets)} packets.")


def insert_alerts():
    """Import the current security alerts JSON."""

    input_file = "results/security_alerts.json"

    if not os.path.exists(input_file):
        print("Security alerts file not found.")
        return

    with open(input_file, "r") as file:
        data = json.load(file)

    alerts = data.get("alerts", [])

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    for alert in alerts:
        cursor.execute("""
            INSERT INTO alerts
            (
                timestamp,
                source_ip,
                alert_type,
                severity,
                unique_ports,
                description
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            alert.get("timestamp"),
            alert.get("source_ip"),
            alert.get("alert_type"),
            alert.get("severity"),
            alert.get("unique_ports"),
            alert.get("description")
        ))

    connection.commit()
    connection.close()

    print(f"Inserted {len(alerts)} alerts.")


def show_database_summary():
    """Show current database totals."""

    connection = sqlite3.connect(DATABASE_FILE)
    cursor = connection.cursor()

    print()
    print("=" * 50)
    print("DATABASE SUMMARY")
    print("=" * 50)

    for table in ["scan_results", "packets", "alerts"]:
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        count = cursor.fetchone()[0]
        print(f"{table:<20}: {count}")

    connection.close()


def main():
    print("=" * 50)
    print("          SECURITY MONITOR DATABASE")
    print("=" * 50)

    create_database()

    clear_database()

    print()
    print("Loading current JSON data...")

    insert_scan_results()
    insert_packets()
    insert_alerts()

    show_database_summary()

    print()
    print("Database update complete.")


if __name__ == "__main__":
    main()
