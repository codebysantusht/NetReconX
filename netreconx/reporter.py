from pathlib import Path
from datetime import datetime
from html import escape


class HTMLReporter:

    def __init__(self, output_dir="reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    def generate(self, target, results, findings):

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        safe_target = target.replace("/", "_").replace(":", "_")

        filename = f"netreconx_{safe_target}.html"

        report_file = self.output_dir / filename

        # ---------------------------------
        # Statistics
        # ---------------------------------

        open_ports = 0

        for host in results:
            for port in host["ports"]:
                if port["state"] == "open":
                    open_ports += 1

        vulnerabilities = [
            finding
            for finding in findings
            if finding["type"] == "NSE_FINDING"
        ]

        exposed_services = [
            finding
            for finding in findings
            if finding["type"] == "EXPOSED_SERVICE"
        ]

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for finding in vulnerabilities:

            severity = finding["risk"]

            if severity in severity_counts:
                severity_counts[severity] += 1

        # ---------------------------------
        # Attack Surface
        # ---------------------------------

        port_rows = ""

        for host in results:

            for port in host["ports"]:

                port_rows += f"""
                <tr>
                    <td>{escape(str(host["ip"]))}</td>
                    <td>{escape(str(port["port"]))}</td>
                    <td>{escape(str(port["protocol"]))}</td>
                    <td>{escape(str(port["service"]))}</td>
                    <td>{escape(str(port["version"]))}</td>
                    <td>{escape(str(port["state"]))}</td>
                </tr>
                """

        # ---------------------------------
        # Vulnerability Findings
        # ---------------------------------

        vulnerability_cards = ""

        if vulnerabilities:

            for finding in vulnerabilities:

                severity = finding["risk"]

                cves = (
                    ", ".join(finding["cves"])
                    if finding["cves"]
                    else "N/A"
                )

                cvss = (
                    str(finding["cvss"])
                    if finding["cvss"] is not None
                    else "N/A"
                )

                evidence = (
                    finding["evidence"]
                    if finding["evidence"]
                    else "N/A"
                )

                impact = finding.get(
                    "impact",
                    "Impact information unavailable."
                )

                remediation = finding.get(
                    "remediation",
                    "Review and remediate the affected service."
                )

                script = finding.get(
                    "script",
                    "N/A"
                )

                vulnerability_cards += f"""
                <div class="finding">

                    <div class="finding-header">

                        <span class="severity {severity.lower()}">
                            {escape(severity)}
                        </span>

                        <h3>
                            {escape(str(finding["title"]))}
                        </h3>

                    </div>

                    <div class="finding-grid">

                        <div>
                            <strong>Host</strong>
                            <span>
                                {escape(str(finding["host"]))}
                            </span>
                        </div>

                        <div>
                            <strong>Port</strong>
                            <span>
                                {escape(str(finding["port"]))}
                                /
                                {escape(str(finding["protocol"]))}
                            </span>
                        </div>

                        <div>
                            <strong>Service</strong>
                            <span>
                                {escape(str(finding["service"]))}
                            </span>
                        </div>

                        <div>
                            <strong>Version</strong>
                            <span>
                                {escape(str(finding["version"]))}
                            </span>
                        </div>

                        <div>
                            <strong>CVSS</strong>
                            <span>
                                {escape(cvss)}
                            </span>
                        </div>

                        <div>
                            <strong>CVE</strong>
                            <span>
                                {escape(cves)}
                            </span>
                        </div>

                        <div>
                            <strong>NSE Script</strong>
                            <span>
                                {escape(str(script))}
                            </span>
                        </div>

                    </div>

                    <div class="info-block">

                        <h4>Detection</h4>

                        <p>
                            {escape(str(finding["reason"]))}
                        </p>

                    </div>

                    <div class="info-block">

                        <h4>Impact</h4>

                        <p>
                            {escape(str(impact))}
                        </p>

                    </div>

                    <div class="info-block remediation">

                        <h4>Remediation</h4>

                        <p>
                            {escape(str(remediation))}
                        </p>

                    </div>

                    <details>

                        <summary>
                            View NSE Evidence
                        </summary>

                        <pre>{escape(str(evidence))}</pre>

                    </details>

                </div>
                """

        else:

            vulnerability_cards = """
            <p class="no-findings">
                No NSE vulnerability findings detected.
            </p>
            """

        # ---------------------------------
        # HTML
        # ---------------------------------

        html = f"""
<!DOCTYPE html>

<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<title>
    NetReconX Security Assessment
</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    font-family:
        Arial,
        Helvetica,
        sans-serif;

    background: #f4f6f8;
    color: #1f2937;
}}

.container {{
    width: 92%;
    max-width: 1200px;
    margin: auto;
}}

.header {{
    background: #111827;
    color: white;
    padding: 40px 0;
}}

.header h1 {{
    margin: 0;
    font-size: 34px;
}}

.header p {{
    margin-top: 10px;
    color: #cbd5e1;
    font-size: 16px;
}}

.section {{
    background: white;
    margin: 25px 0;
    padding: 28px;
    border-radius: 10px;
    box-shadow:
        0 2px 8px rgba(0, 0, 0, 0.05);
}}

.section h2 {{
    margin-top: 0;
    margin-bottom: 20px;
}}

.stats {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));

    gap: 15px;
}}

.stat {{
    background: #f8fafc;
    padding: 20px;
    border-radius: 8px;
    border-left: 5px solid #64748b;
}}

.stat h3 {{
    margin: 0;
    font-size: 30px;
}}

.stat p {{
    margin:
        8px 0 0;

    color: #64748b;
}}

table {{
    width: 100%;
    border-collapse: collapse;
}}

th,
td {{
    padding: 12px;
    text-align: left;
    border-bottom:
        1px solid #e5e7eb;
}}

th {{
    background: #f8fafc;
}}

tr:hover {{
    background: #f9fafb;
}}

.finding {{
    border:
        1px solid #e5e7eb;

    border-radius: 10px;

    margin: 20px 0;

    padding: 22px;

    background: #ffffff;
}}

.finding-header {{
    display: flex;
    align-items: center;
    gap: 15px;

    margin-bottom: 20px;
}}

.finding-header h3 {{
    margin: 0;
    font-size: 20px;
}}

.severity {{
    padding:
        6px 12px;

    border-radius: 20px;

    font-size: 12px;

    font-weight: bold;

    white-space: nowrap;
}}

.critical {{
    background: #fee2e2;
    color: #991b1b;
}}

.high {{
    background: #ffedd5;
    color: #9a3412;
}}

.medium {{
    background: #fef3c7;
    color: #92400e;
}}

.low {{
    background: #dcfce7;
    color: #166534;
}}

.finding-grid {{
    display: grid;

    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));

    gap: 12px;

    margin-bottom: 20px;
}}

.finding-grid div {{
    background: #f8fafc;

    padding: 12px;

    border-radius: 6px;
}}

.finding-grid strong {{
    display: block;

    font-size: 12px;

    color: #64748b;

    margin-bottom: 5px;
}}

.finding-grid span {{
    word-break: break-word;
}}

.info-block {{
    margin-top: 18px;

    padding: 15px;

    background: #f8fafc;

    border-radius: 7px;
}}

.info-block h4 {{
    margin:
        0 0 8px;

    font-size: 15px;
}}

.info-block p {{
    margin: 0;

    line-height: 1.6;
}}

.remediation {{
    background: #f0fdf4;
    border-left:
        4px solid #16a34a;
}}

pre {{
    background: #111827;

    color: #e5e7eb;

    padding: 15px;

    border-radius: 6px;

    overflow-x: auto;

    white-space: pre-wrap;

    font-size: 13px;

    line-height: 1.5;
}}

summary {{
    cursor: pointer;

    font-weight: bold;

    padding-top: 15px;
}}

.no-findings {{
    padding: 20px;

    background: #f0fdf4;

    border-radius: 8px;

    color: #166534;
}}

.footer {{
    text-align: center;

    padding: 30px;

    color: #64748b;

    font-size: 14px;
}}

@media print {{

    body {{
        background: white;
    }}

    .section {{
        box-shadow: none;
        break-inside: avoid;
    }}

    .finding {{
        break-inside: avoid;
    }}

}}

</style>

</head>


<body>


<header class="header">

<div class="container">

<h1>
    NetReconX
</h1>

<p>
    Network Reconnaissance & Vulnerability Assessment
</p>

</div>

</header>


<main class="container">


<!-- Assessment Information -->

<section class="section">

<h2>
    Assessment Information
</h2>

<p>
    <strong>Target:</strong>
    {escape(str(target))}
</p>

<p>
    <strong>Scan Date:</strong>
    {escape(timestamp)}
</p>

<p>
    <strong>Scanner:</strong>
    NetReconX
</p>

</section>


<!-- Executive Summary -->

<section class="section">

<h2>
    Executive Summary
</h2>

<div class="stats">

<div class="stat">
    <h3>{len(results)}</h3>
    <p>Hosts Discovered</p>
</div>

<div class="stat">
    <h3>{open_ports}</h3>
    <p>Open Ports</p>
</div>

<div class="stat">
    <h3>{len(vulnerabilities)}</h3>
    <p>Vulnerabilities</p>
</div>

<div class="stat">
    <h3>{len(exposed_services)}</h3>
    <p>Exposed Services</p>
</div>

</div>

</section>


<!-- Risk Summary -->

<section class="section">

<h2>
    Vulnerability Risk Summary
</h2>

<div class="stats">

<div class="stat">
    <h3>{severity_counts["CRITICAL"]}</h3>
    <p>Critical</p>
</div>

<div class="stat">
    <h3>{severity_counts["HIGH"]}</h3>
    <p>High</p>
</div>

<div class="stat">
    <h3>{severity_counts["MEDIUM"]}</h3>
    <p>Medium</p>
</div>

<div class="stat">
    <h3>{severity_counts["LOW"]}</h3>
    <p>Low</p>
</div>

</div>

</section>


<!-- Attack Surface -->

<section class="section">

<h2>
    Attack Surface
</h2>

<table>

<thead>

<tr>
    <th>Host</th>
    <th>Port</th>
    <th>Protocol</th>
    <th>Service</th>
    <th>Version</th>
    <th>State</th>
</tr>

</thead>

<tbody>

{port_rows}

</tbody>

</table>

</section>


<!-- Vulnerability Findings -->

<section class="section">

<h2>
    Vulnerability Findings
</h2>

{vulnerability_cards}

</section>


</main>


<footer class="footer">

NetReconX Security Assessment Report

</footer>


</body>

</html>
"""

        # ---------------------------------
        # Save report
        # ---------------------------------

        report_file.write_text(
            html,
            encoding="utf-8"
        )

        return report_file
