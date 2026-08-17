import sqlite3
from flask import Flask, render_template


app = Flask(__name__)

DATABASE = "results/security_monitor.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


@app.route("/")
def dashboard():
    connection = get_connection()

    scan_count = connection.execute(
        "SELECT COUNT(*) FROM scan_results"
    ).fetchone()[0]

    packet_count = connection.execute(
        "SELECT COUNT(*) FROM packets"
    ).fetchone()[0]

    alert_count = connection.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    open_ports = connection.execute(
        "SELECT COUNT(*) FROM scan_results WHERE state = 'OPEN'"
    ).fetchone()[0]

    recent_scans = connection.execute(
        """
        SELECT target_ip, port, state, service, timestamp
        FROM scan_results
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

    recent_packets = connection.execute(
        """
        SELECT timestamp, source_ip, destination_ip,
               protocol, source_port, destination_port
        FROM packets
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

    recent_alerts = connection.execute(
        """
        SELECT timestamp, source_ip, alert_type,
               severity, unique_ports, description
        FROM alerts
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

    protocol_stats = connection.execute(
        """
        SELECT protocol, COUNT(*) AS count
        FROM packets
        GROUP BY protocol
        ORDER BY count DESC
        """
    ).fetchall()

    severity_stats = connection.execute(
        """
        SELECT severity, COUNT(*) AS count
        FROM alerts
        GROUP BY severity
        ORDER BY count DESC
        """
    ).fetchall()

    max_protocol_count = max(
        [row["count"] for row in protocol_stats],
        default=1
    )

    max_severity_count = max(
        [row["count"] for row in severity_stats],
        default=1
    )

    connection.close()

    return render_template(
        "dashboard.html",
        scan_count=scan_count,
        packet_count=packet_count,
        alert_count=alert_count,
        open_ports=open_ports,
        recent_scans=recent_scans,
        recent_packets=recent_packets,
        recent_alerts=recent_alerts,
        protocol_stats=protocol_stats,
        severity_stats=severity_stats,
        max_protocol_count=max_protocol_count,
        max_severity_count=max_severity_count
    )


@app.route("/scans")
def scans():
    connection = get_connection()

    scan_results = connection.execute(
        """
        SELECT target_ip, port, state, service, timestamp
        FROM scan_results
        ORDER BY id DESC
        LIMIT 100
        """
    ).fetchall()

    connection.close()

    return render_template(
        "scans.html",
        scan_results=scan_results
    )


@app.route("/packets")
def packets():
    connection = get_connection()

    packet_results = connection.execute(
        """
        SELECT timestamp, source_ip, destination_ip,
               protocol, source_port, destination_port
        FROM packets
        ORDER BY id DESC
        LIMIT 100
        """
    ).fetchall()

    connection.close()

    return render_template(
        "packets.html",
        packets=packet_results
    )


@app.route("/alerts")
def alerts():
    connection = get_connection()

    alert_results = connection.execute(
        """
        SELECT timestamp, source_ip, alert_type,
               severity, unique_ports, description
        FROM alerts
        ORDER BY id DESC
        LIMIT 100
        """
    ).fetchall()

    connection.close()

    return render_template(
        "alerts.html",
        alerts=alert_results
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
