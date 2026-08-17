import os
import pwd
import subprocess
import sys
import time


PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))


def run_command(command, use_sudo=False):
    """
    Run a project command using the current virtual-environment Python.
    """

    if use_sudo:
        command = ["sudo", sys.executable] + command
    else:
        command = [sys.executable] + command

    try:
        result = subprocess.run(command, cwd=PROJECT_ROOT)
        return result.returncode == 0

    except Exception as error:
        print(f"Error running command: {error}")
        return False


def fix_packet_file_permissions():
    """
    Packet capture runs with sudo, so make the generated JSON
    owned by the normal user afterward.
    """

    packet_file = os.path.join(
        PROJECT_ROOT,
        "results",
        "packet_results.json"
    )

    if not os.path.exists(packet_file):
        return

    try:
        username = pwd.getpwuid(os.getuid()).pw_name
        group = pwd.getpwuid(os.getuid()).pw_name

        subprocess.run(
            [
                "sudo",
                "chown",
                f"{username}:{group}",
                packet_file
            ],
            cwd=PROJECT_ROOT,
            check=False
        )

    except Exception as error:
        print(f"Permission fix warning: {error}")


def run_port_scanner():
    print("\nStarting Port Scanner...\n")

    success = run_command(
        ["scanner/port_scanner.py"]
    )

    if success:
        print("\nPort scan finished successfully.")
    else:
        print("\nPort scan failed.")


def run_packet_analyzer():
    print("\nStarting Packet Analyzer...")
    print("You may be asked for your Kali password.\n")

    success = run_command(
        ["analyzer/packet_analyzer.py"],
        use_sudo=True
    )

    fix_packet_file_permissions()

    if success:
        print("\nPacket capture finished successfully.")
    else:
        print("\nPacket capture failed.")


def run_threat_detector():
    print("\nStarting Threat Detector...\n")

    success = run_command(
        ["detection/threat_detector.py"]
    )

    if success:
        print("\nThreat analysis finished successfully.")
    else:
        print("\nThreat analysis failed.")


def update_database():
    print("\nUpdating Database...\n")

    success = run_command(
        ["database/database.py"]
    )

    if success:
        print("\nDatabase updated successfully.")
    else:
        print("\nDatabase update failed.")


def start_dashboard():
    print("\nStarting Flask Dashboard...")

    try:
        process = subprocess.Popen(
            [sys.executable, "dashboard/app.py"],
            cwd=PROJECT_ROOT
        )

        time.sleep(2)

        subprocess.Popen(
            ["xdg-open", "http://127.0.0.1:5000"]
        )

        print("Dashboard started.")
        print("Open: http://127.0.0.1:5000")
        print(f"Dashboard process ID: {process.pid}")

    except Exception as error:
        print(f"Could not start dashboard: {error}")


def run_full_monitoring_cycle():
    """
    Run the main cybersecurity workflow.
    """

    print()
    print("=" * 60)
    print("           FULL MONITORING CYCLE")
    print("=" * 60)

    # Step 1: Port scan
    print("\n[1/4] Running Port Scanner...")
    if not run_command(["scanner/port_scanner.py"]):
        print("Port scanner failed.")
        return

    # Step 2: Packet capture
    print("\n[2/4] Capturing Network Packets...")
    if not run_command(
        ["analyzer/packet_analyzer.py"],
        use_sudo=True
    ):
        print("Packet analyzer failed.")
        fix_packet_file_permissions()
        return

    fix_packet_file_permissions()

    # Step 3: Threat detection
    print("\n[3/4] Running Threat Detector...")
    if not run_command(["detection/threat_detector.py"]):
        print("Threat detector failed.")
        return

    # Step 4: Database update
    print("\n[4/4] Updating Database...")
    if not run_command(["database/database.py"]):
        print("Database update failed.")
        return

    print()
    print("=" * 60)
    print("       FULL MONITORING CYCLE COMPLETE")
    print("=" * 60)
    print()
    print("The latest scan, packets, alerts, and database")
    print("records are now ready for the dashboard.")


def show_menu():
    while True:

        print()
        print("=" * 60)
        print("              NETWORK SECURITY MONITOR")
        print("=" * 60)

        print("1. Run Port Scanner")
        print("2. Capture Network Packets")
        print("3. Analyze Threats")
        print("4. Update Database")
        print("5. Start Dashboard")
        print("6. Run Full Monitoring Cycle")
        print("7. Exit")

        print("=" * 60)

        choice = input("Choose an option: ").strip()

        if choice == "1":
            run_port_scanner()

        elif choice == "2":
            run_packet_analyzer()

        elif choice == "3":
            run_threat_detector()

        elif choice == "4":
            update_database()

        elif choice == "5":
            start_dashboard()

        elif choice == "6":
            run_full_monitoring_cycle()

        elif choice == "7":
            print("\nExiting Network Security Monitor...")
            break

        else:
            print("\nInvalid choice. Please select 1-7.")


if __name__ == "__main__":
    show_menu()
