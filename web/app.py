from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    send_from_directory
)

from pathlib import Path
import sys


# ---------------------------------
# Project root
# ---------------------------------

BASE_DIR = Path(
    __file__
).resolve().parent.parent

sys.path.insert(
    0,
    str(BASE_DIR)
)


# ---------------------------------
# NetReconX imports
# ---------------------------------

from netreconx.scanner import NmapScanner
from netreconx.parser import NmapParser
from netreconx.analyzer import RiskAnalyzer
from netreconx.reporter import HTMLReporter
from netreconx.database import ScanDatabase
from netreconx.comparison import ScanComparator


# ---------------------------------
# Flask application
# ---------------------------------

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static"
)


REPORTS_DIR = BASE_DIR / "reports"

REPORTS_DIR.mkdir(
    exist_ok=True
)


# ---------------------------------
# Dashboard
# ---------------------------------

@app.route("/")
def index():

    database = ScanDatabase()

    stats = database.get_dashboard_stats()

    recent_scans = database.get_scan_history()[:5]

    database.close()

    return render_template(
        "index.html",
        stats=stats,
        recent_scans=recent_scans
)


# ---------------------------------
# Serve HTML report
# ---------------------------------

@app.route(
    "/report/<path:filename>"
)
def report(filename):
    return send_from_directory(
        REPORTS_DIR,
        filename
    )



# ---------------------------------
# Scan History
# ---------------------------------

@app.route("/history")
def history():

    database = ScanDatabase()

    scans = database.get_scan_history()

    database.close()

    return render_template(
        "history.html",
        scans=scans
    )


# ---------------------------------
# Individual Scan Details
# ---------------------------------

@app.route(
    "/history/<int:scan_id>"
)
def scan_details(scan_id):

    database = ScanDatabase()

    cursor = database.connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            target,
            timestamp
        FROM scans
        WHERE id = ?
        """,
        (scan_id,)
    )

    scan = cursor.fetchone()

    if not scan:

        database.close()

        return (
            "Scan not found",
            404
        )

    # ---------------------------------
    # Get ports
    # ---------------------------------

    ports = database.get_ports(
        scan_id
    )

    # ---------------------------------
    # Get findings
    # ---------------------------------

    findings = database.get_findings(
        scan_id
    )

    database.close()

    # ---------------------------------
    # Calculate open ports
    # ---------------------------------

    open_ports = 0

    for port in ports:

        if port[3] == "open":

            open_ports += 1

    # ---------------------------------
    # Calculate severity
    # ---------------------------------

    critical = 0
    high = 0
    medium = 0
    low = 0

    for finding in findings:

        risk = str(
            finding[3]
        ).upper()

        if risk == "CRITICAL":

            critical += 1

        elif risk == "HIGH":

            high += 1

        elif risk == "MEDIUM":

            medium += 1

        elif risk == "LOW":

            low += 1

    # ---------------------------------
    # Render scan details
    # ---------------------------------

    return render_template(

        "scan_details.html",

        scan=scan,

        ports=ports,

        findings=findings,

        open_ports=open_ports,

        critical=critical,

        high=high,

        medium=medium,

        low=low

    )


# ---------------------------------
# Scan
# ---------------------------------

@app.route(
    "/scan",
    methods=["POST"]
)
def scan():

    target = request.form.get(
        "target",
        ""
    ).strip()

    if not target:

        return redirect(
            url_for("index")
        )

    # ---------------------------------
    # Nmap
    # ---------------------------------

    scanner = NmapScanner()

    xml_file = scanner.scan(
        target
    )

    if xml_file is None:

        return render_template(
            "results.html",
            error="Nmap scan failed.",
            target=target
        )

    # ---------------------------------
    # Parser
    # ---------------------------------

    parser = NmapParser(
        xml_file
    )

    try:

        results = parser.parse()

    except Exception as error:

        return render_template(
            "results.html",
            error=(
                f"Parser error: {error}"
            ),
            target=target
        )

    # ---------------------------------
    # Analyzer
    # ---------------------------------

    analyzer = RiskAnalyzer()

    findings = analyzer.analyze(
        results
    )

    # ---------------------------------
    # Database
    # ---------------------------------

    database = ScanDatabase()

    scan_id = database.save_scan(
        target,
        results,
        findings
    )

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
        if finding["type"]
        == "NSE_FINDING"
    ]

    exposed_services = [
        finding
        for finding in findings
        if finding["type"]
        == "EXPOSED_SERVICE"
    ]

    severity_counts = {

        "CRITICAL": 0,

        "HIGH": 0,

        "MEDIUM": 0,

        "LOW": 0

    }

    for finding in vulnerabilities:

        risk = finding["risk"]

        if risk in severity_counts:

            severity_counts[risk] += 1

    # ---------------------------------
    # Scan Comparison
    # ---------------------------------

    comparison = {

        "has_previous": False,

        "previous_timestamp": None,

        "new_ports": [],

        "removed_ports": [],

        "changed_services": [],

        "new_findings": [],

        "resolved_findings": []

    }

    comparator = ScanComparator()

    previous_scan = database.get_previous_scan(
        target,
        scan_id
    )

    if previous_scan:

        comparison["has_previous"] = True

        comparison[
            "previous_timestamp"
        ] = previous_scan[1]

        previous_scan_id = previous_scan[0]

        # ---------------------------------
        # Port comparison
        # ---------------------------------

        previous_ports = database.get_ports(
            previous_scan_id
        )

        current_ports = database.get_ports(
            scan_id
        )

        port_changes = (
            comparator.compare_ports(
                previous_ports,
                current_ports
            )
        )

        comparison["new_ports"] = (
            port_changes["new_ports"]
        )

        comparison["removed_ports"] = (
            port_changes["removed_ports"]
        )

        comparison["changed_services"] = (
            port_changes[
                "changed_services"
            ]
        )

        # ---------------------------------
        # Finding comparison
        # ---------------------------------

        previous_findings = (
            database.get_findings(
                previous_scan_id
            )
        )

        current_findings = (
            database.get_findings(
                scan_id
            )
        )

        finding_changes = (
            comparator.compare_findings(
                previous_findings,
                current_findings
            )
        )

        comparison["new_findings"] = (
            finding_changes[
                "new_findings"
            ]
        )

        comparison[
            "resolved_findings"
        ] = finding_changes[
            "resolved_findings"
        ]

    # ---------------------------------
    # Generate HTML report
    # ---------------------------------

    reporter = HTMLReporter()

    report_file = reporter.generate(
        target,
        results,
        findings
    )

    report_filename = Path(
        report_file
    ).name

    database.close()

    # ---------------------------------
    # Results
    # ---------------------------------

    return render_template(

        "results.html",

        target=target,

        scan_id=scan_id,

        hosts=len(results),

        open_ports=open_ports,

        vulnerabilities=len(
            vulnerabilities
        ),

        exposed_services=len(
            exposed_services
        ),

        critical=severity_counts[
            "CRITICAL"
        ],

        high=severity_counts[
            "HIGH"
        ],

        medium=severity_counts[
            "MEDIUM"
        ],

        low=severity_counts[
            "LOW"
        ],

        findings=findings,

        report_filename=(
            report_filename
        ),

        comparison=comparison

    )


# ---------------------------------
# Run Flask
# ---------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
