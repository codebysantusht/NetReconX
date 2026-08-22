# NetReconX
[![NetReconX CI](https://github.com/codebysantusht/NetReconX/actions/workflows/ci.yml/badge.svg)](https://github.com/codebysantusht/NetReconX/actions/workflows/ci.yml)

## Network Reconnaissance & Vulnerability Assessment Framework

NetReconX is a Python-based network reconnaissance and vulnerability assessment framework built around Nmap.

It automates network scanning, service detection, NSE-based vulnerability identification, risk classification, scan history, scan comparison, database storage, and HTML reporting through a Flask web interface.

> Developed and tested in an authorized lab environment using Kali Linux and VirtualBox.

---

## Features

- Nmap host and service discovery
- Service and version detection
- Nmap NSE vulnerability scanning
- Automated security finding classification
- Risk severity classification
- CVE extraction from NSE findings
- SQLite-based scan database
- Scan history
- Scan-to-scan comparison
- New and removed port detection
- Service/version change detection
- New and resolved vulnerability detection
- Web-based dashboard
- Individual scan details
- Open ports and services table
- Professional HTML security reports
- Historical scan statistics

---

## Architecture

```text
                    +----------------------+
                    |      Web Browser     |
                    +----------+-----------+
                               |
                               v
                    +----------------------+
                    |      Flask Web UI    |
                    +----------+-----------+
                               |
             +-----------------+-----------------+
             |                 |                 |
             v                 v                 v
       +-----------+     +-----------+     +-----------+
       |  Scanner  |     |  Parser   |     | Analyzer  |
       +-----+-----+     +-----+-----+     +-----+-----+
             |                 |                 |
             v                 v                 v
           Nmap            scan.xml       Risk Findings
                               |
                               v
                       +---------------+
                       |   Database    |
                       |    SQLite     |
                       +-------+-------+
                               |
                +--------------+--------------+
                |                             |
                v                             v
        Scan Comparison                HTML Reporting
```

---

## Screenshots

### Dashboard

![NetReconX Dashboard](screenshots/Screenshot_2026-08-22_10_54_57.png)

### Scan History

![NetReconX Scan History](screenshots/Screenshot_2026-08-22_10_55_26.png)

### Scan Details

![NetReconX Scan Details](screenshots/Screenshot_2026-08-22_10_55_55.png)

### Scan Results

![NetReconX Scan Results](screenshots/Screenshot_2026-08-22_10_56_25.png)

---

## Project Structure

```text
NetReconX/
│
├── netreconx/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── comparison.py
│   ├── database.py
│   ├── parser.py
│   ├── reporter.py
│   └── scanner.py
│
├── web/
│   ├── __init__.py
│   ├── app.py
│   │
│   ├── static/
│   │   └── style.css
│   │
│   └── templates/
│       ├── history.html
│       ├── index.html
│       ├── results.html
│       └── scan_details.html
│
├── screenshots/
│   ├── Screenshot_2026-08-22_10_54_57.png
│   ├── Screenshot_2026-08-22_10_55_26.png
│   ├── Screenshot_2026-08-22_10_55_55.png
│   └── Screenshot_2026-08-22_10_56_25.png
│
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Technology Stack

- **Python**
- **Flask**
- **Nmap**
- **Nmap NSE**
- **SQLite**
- **HTML5**
- **CSS3**
- **Kali Linux**
- **VirtualBox**

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/codebysantusht/NetReconX.git
cd NetReconX
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
```

### 3. Activate the virtual environment

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Verify Nmap installation

```bash
nmap --version
```

---

## Usage

Start the Flask application:

```bash
python3 web/app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

Enter an authorized lab target and start the security scan.

---

## Workflow

```text
Target
  |
  v
Nmap Scan
  |
  v
XML Output
  |
  v
Nmap Parser
  |
  v
Risk Analyzer
  |
  +----> Security Findings
  |
  v
SQLite Database
  |
  +----> Scan History
  |
  +----> Scan Comparison
  |
  +----> HTML Reports
```

---

## Risk Classification

NetReconX classifies security findings into four severity levels:

| Severity | Description |
|----------|-------------|
| Critical | Extremely high-risk security finding |
| High | High-risk security finding |
| Medium | Moderate security finding |
| Low | Lower-risk security finding |

---

## Scan Comparison

NetReconX supports historical comparison between scans.

It can identify:

- New open ports
- Removed ports
- Service changes
- Version changes
- New vulnerabilities
- Resolved vulnerabilities

This allows security teams to track changes in the security posture of a target over time.

---

## Database

NetReconX uses SQLite for persistent storage of:

- Scan information
- Open ports
- Services
- Versions
- Security findings
- Severity information
- Scan timestamps

---

## Security Notice

NetReconX is intended for **authorized security testing and educational lab environments only**.

Do not use this framework against systems, networks, or applications without explicit authorization.

The author is not responsible for unauthorized or illegal use of this project.

---

## Future Improvements

Potential future improvements include:

- PDF report generation
- Authentication and role-based access control
- REST API
- Advanced vulnerability correlation
- CVSS scoring
- Multi-target scanning
- Scheduled scans
- Email notifications
- Export to JSON/CSV
- Improved scan comparison visualization
- Docker support

---

## Author

**Santusht Lakhanpal**

Cybersecurity | Network Security | Vulnerability Assessment | Penetration Testing

GitHub: `https://github.com/codebysantusht`

---

## License

This project is intended for educational and authorized security testing purposes.
