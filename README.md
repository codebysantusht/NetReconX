# NetReconX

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
