from netreconx.scanner import NmapScanner
from netreconx.parser import NmapParser
from netreconx.analyzer import RiskAnalyzer
from netreconx.reporter import HTMLReporter
from netreconx.database import ScanDatabase
from netreconx.comparison import ScanComparator


def main():

    print("=" * 60)
    print("              NetReconX")
    print("    Network Reconnaissance Framework")
    print("=" * 60)

    target = input("[?] Enter target: ").strip()

    if not target:
        print("[-] Target cannot be empty")
        return

    # ---------------------------------
    # Phase 1: Nmap Scan
    # ---------------------------------

    scanner = NmapScanner()

    xml_file = scanner.scan(target)

    if xml_file is None:
        return

    # ---------------------------------
    # Phase 2: Parse Nmap XML
    # ---------------------------------

    parser = NmapParser(xml_file)

    try:
        results = parser.parse()

    except Exception as error:
        print(f"[-] Failed to parse Nmap results: {error}")
        return

    # ---------------------------------
    # Phase 3: Display Scan Results
    # ---------------------------------

    print("\n" + "=" * 60)
    print("                    SCAN RESULTS")
    print("=" * 60)

    for host in results:

        print(f"\nHost   : {host['ip']}")
        print(f"Status : {host['status']}")

        print("\nPORT     STATE      SERVICE        VERSION")
        print("-" * 60)

        for port in host["ports"]:

            print(
                f"{port['port']:<9}"
                f"{port['state']:<11}"
                f"{port['service']:<15}"
                f"{port['version']}"
            )

    # ---------------------------------
    # Phase 4: Risk Analysis
    # ---------------------------------

    analyzer = RiskAnalyzer()

    findings = analyzer.analyze(results)

    # ---------------------------------
    # Phase 5: Security Findings
    # ---------------------------------

    print("\n" + "=" * 60)
    print("                 SECURITY FINDINGS")
    print("=" * 60)

    if not findings:

        print("\n[+] No security findings detected.")

    else:

        for finding in findings:

            print(
                f"\n[{finding['risk']}] "
                f"{finding['host']}:{finding['port']}"
            )

            print(f"    Type    : {finding['type']}")
            print(f"    Title   : {finding['title']}")
            print(f"    Service : {finding['service']}")
            print(f"    Version : {finding['version']}")

            if finding["cvss"] is not None:

                print(
                    f"    CVSS    : "
                    f"{finding['cvss']}"
                )

            if finding["cves"]:

                print(
                    "    CVEs    : "
                    + ", ".join(finding["cves"])
                )

            print(
                f"    Reason  : "
                f"{finding['reason']}"
            )

    # ---------------------------------
    # Phase 6: Risk Summary
    # ---------------------------------

    risk_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in findings:

        risk = finding["risk"].upper()

        if risk in risk_counts:

            risk_counts[risk] += 1

    print("\n" + "=" * 60)
    print("                    SUMMARY")
    print("=" * 60)

    print(
        f"\nTotal Findings : "
        f"{len(findings)}"
    )

    print(
        f"Critical       : "
        f"{risk_counts['CRITICAL']}"
    )

    print(
        f"High           : "
        f"{risk_counts['HIGH']}"
    )

    print(
        f"Medium         : "
        f"{risk_counts['MEDIUM']}"
    )

    print(
        f"Low            : "
        f"{risk_counts['LOW']}"
    )

    print(
        f"Info           : "
        f"{risk_counts['INFO']}"
    )

    # ---------------------------------
    # Phase 7: Save Scan to Database
    # ---------------------------------

    database = ScanDatabase()

    scan_id = database.save_scan(
        target,
        results,
        findings
    )

    print("\n[+] Scan saved to database")
    print(f"[+] Scan ID: {scan_id}")

    # ---------------------------------
    # Phase 8: Scan Comparison
    # ---------------------------------

    comparator = ScanComparator()

    previous_scan = database.get_previous_scan(
        target,
        scan_id
    )

    print("\n" + "=" * 60)
    print("                 SCAN COMPARISON")
    print("=" * 60)

    if previous_scan:

        previous_scan_id = previous_scan[0]
        previous_timestamp = previous_scan[1]

        print(
            f"\nPrevious Scan: "
            f"{previous_timestamp}"
        )

        # ---------------------------------
        # Get previous/current ports
        # ---------------------------------

        previous_ports = database.get_ports(
            previous_scan_id
        )

        current_ports = database.get_ports(
            scan_id
        )

        # ---------------------------------
        # Compare ports
        # ---------------------------------

        port_changes = comparator.compare_ports(
            previous_ports,
            current_ports
        )

        # ---------------------------------
        # New Ports
        # ---------------------------------

        print("\nNEW PORTS")

        if port_changes["new_ports"]:

            for item in port_changes["new_ports"]:

                print(
                    f"  + {item['host']}:"
                    f"{item['port']}/"
                    f"{item['protocol']} "
                    f"{item['service']} "
                    f"{item['version']}"
                )

        else:

            print("  None")

        # ---------------------------------
        # Removed Ports
        # ---------------------------------

        print("\nREMOVED PORTS")

        if port_changes["removed_ports"]:

            for item in port_changes["removed_ports"]:

                print(
                    f"  - {item['host']}:"
                    f"{item['port']}/"
                    f"{item['protocol']} "
                    f"{item['service']} "
                    f"{item['version']}"
                )

        else:

            print("  None")

        # ---------------------------------
        # Service / Version Changes
        # ---------------------------------

        print("\nSERVICE / VERSION CHANGES")

        if port_changes["changed_services"]:

            for item in port_changes[
                "changed_services"
            ]:

                print(
                    f"\n  {item['host']}:"
                    f"{item['port']}/"
                    f"{item['protocol']}"
                )

                if (
                    item["old_service"]
                    != item["new_service"]
                ):

                    print(
                        f"    Service: "
                        f"{item['old_service']} "
                        f"-> "
                        f"{item['new_service']}"
                    )

                if (
                    item["old_version"]
                    != item["new_version"]
                ):

                    print(
                        f"    Version: "
                        f"{item['old_version']} "
                        f"-> "
                        f"{item['new_version']}"
                    )

                if (
                    item["old_state"]
                    != item["new_state"]
                ):

                    print(
                        f"    State: "
                        f"{item['old_state']} "
                        f"-> "
                        f"{item['new_state']}"
                    )

        else:

            print("  None")

        # ---------------------------------
        # Get previous/current findings
        # ---------------------------------

        previous_findings = database.get_findings(
            previous_scan_id
        )

        current_findings = database.get_findings(
            scan_id
        )

        # ---------------------------------
        # Compare findings
        # ---------------------------------

        finding_changes = comparator.compare_findings(
            previous_findings,
            current_findings
        )

        # ---------------------------------
        # New Findings
        # ---------------------------------

        print("\nNEW FINDINGS")

        if finding_changes["new_findings"]:

            for item in finding_changes[
                "new_findings"
            ]:

                print(
                    f"  + [{item['risk']}] "
                    f"{item['host']}:"
                    f"{item['port']} - "
                    f"{item['title']}"
                )

        else:

            print("  None")

        # ---------------------------------
        # Resolved Findings
        # ---------------------------------

        print("\nRESOLVED FINDINGS")

        if finding_changes["resolved_findings"]:

            for item in finding_changes[
                "resolved_findings"
            ]:

                print(
                    f"  - [{item['risk']}] "
                    f"{item['host']}:"
                    f"{item['port']} - "
                    f"{item['title']}"
                )

        else:

            print("  None")

    else:

        print("\n[+] No previous scan found.")
        print(
            "[+] This scan will be used "
            "as the baseline."
        )

    # ---------------------------------
    # Phase 9: Generate HTML Report
    # ---------------------------------

    reporter = HTMLReporter()

    report_file = reporter.generate(
        target,
        results,
        findings
    )

    print(
        f"\n[+] HTML report generated: "
        f"{report_file}"
    )

    # ---------------------------------
    # Phase 10: Close Database
    # ---------------------------------

    database.close()

    print(
        "\n[+] NetReconX scan completed "
        "successfully."
    )


if __name__ == "__main__":
    main()
