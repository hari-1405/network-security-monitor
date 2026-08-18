# Network Security Monitoring System

A Python-based cybersecurity project that monitors network activity using TCP port scanning, packet analysis, and rule-based threat detection. The system stores security data in SQLite and displays it through a Flask web dashboard.

## Features

* TCP port scanning
* Common service identification
* Network packet capture using Scapy
* TCP, UDP, and ICMP packet analysis
* Possible port-scan detection
* Security alert generation
* SQLite database storage
* Flask web dashboard
* Automated unit testing

## Technologies

* Python
* Socket
* Scapy
* Flask
* SQLite
* HTML/CSS
* unittest
* Kali Linux

## Project Structure

```text
network-security-monitor/
├── scanner/
│   └── port_scanner.py
├── analyzer/
│   └── packet_analyzer.py
├── detection/
│   └── threat_detector.py
├── database/
│   └── database.py
├── dashboard/
│   ├── app.py
│   └── templates/
│       ├── dashboard.html
│       ├── scans.html
│       ├── packets.html
│       └── alerts.html
├── tests/
│   ├── test_scanner.py
│   └── test_detector.py
├── results/
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

Clone the repository:

```bash
git clone <https://github.com/hari-1405/network-security-monitor.git>
cd network-security-monitor
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install the required packages:

```bash
pip install -r requirements.txt
```

## Usage

Start the main application:

```bash
python main.py
```

The application provides the following options:

```text
1. Run Port Scanner
2. Capture Network Packets
3. Analyze Threats
4. Update Database
5. Start Dashboard
6. Run Full Monitoring Cycle
7. Exit
```

## Web Dashboard

Start the dashboard directly with:

```bash
python dashboard/app.py
```

Open the following address in your browser:

```text
http://127.0.0.1:5000
```

The dashboard provides:

* Network monitoring statistics
* Port scan results
* Captured packet information
* Security alerts
* Protocol statistics
* Alert severity information

## Testing

Run the automated tests with:

```bash
python -m unittest discover -s tests -v
```

The test suite covers:

* Port scanning
* Service identification
* Invalid port handling
* Invalid target handling
* Normal traffic detection
* Possible port-scan detection

## Limitations

* Threat detection is rule-based.
* False positives are possible.
* Packet analysis currently focuses on basic network metadata.
* The project is intended for educational and controlled laboratory use.

## Future Improvements

* Real-time network monitoring
* Additional threat-detection rules
* Machine-learning-based anomaly detection
* Email and security notifications
* User authentication
* Advanced dashboard visualizations
* SIEM integration

## Ethical Use

This project should only be used on systems and networks that you own or have explicit permission to test.

## Author

**Lingubari Hareesh**

## License

This project is intended for educational purposes.
