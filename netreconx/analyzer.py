import re


class RiskAnalyzer:

    def analyze(self, results):

        findings = []

        for host in results:

            for port in host["ports"]:

                port_number = int(port["port"])
                service = port["service"].lower()
                version = port["version"]

                # ---------------------------------
                # Exposed service analysis
                # ---------------------------------

                risk = "LOW"
                reason = "Service exposed"

                if port_number in [23, 512, 513, 514]:
                    risk = "HIGH"
                    reason = "Insecure remote access service exposed"

                elif port_number in [21, 3306, 5432, 5900]:
                    risk = "MEDIUM"
                    reason = "Potentially sensitive service exposed"

                elif port_number in [139, 445]:
                    risk = "MEDIUM"
                    reason = "SMB/NetBIOS service exposed"

                elif port_number in [25, 53, 111]:
                    risk = "LOW"
                    reason = "Network infrastructure service exposed"

                findings.append({
                    "type": "EXPOSED_SERVICE",
                    "host": host["ip"],
                    "port": port["port"],
                    "protocol": port["protocol"],
                    "service": service,
                    "version": version,
                    "risk": risk,
                    "title": f"Exposed {service} service",
                    "reason": reason,
                    "cves": [],
                    "cvss": None,
                    "evidence": None,
                    "script": None,
                    "impact": self._service_impact(service, port_number),
                    "remediation": self._service_remediation(
                        service,
                        port_number
                    )
                })

                # ---------------------------------
                # NSE analysis
                # ---------------------------------

                for script in port.get("scripts", []):

                    script_id = script.get("id", "unknown")
                    output = script.get("output", "")

                    if not output:
                        continue

                    output_upper = output.upper()

                    if "SCRIPT EXECUTION FAILED" in output_upper:
                        continue

                    if "TIMEOUT" in output_upper:
                        continue

                    if "NOT VULNERABLE" in output_upper:
                        continue

                    if not re.search(
                        r"\bVULNERABLE\b",
                        output_upper
                    ):
                        continue

                    # ---------------------------------
                    # CVE extraction
                    # ---------------------------------

                    cves = sorted(
                        set(
                            re.findall(
                                r"CVE-\d{4}-\d{4,7}",
                                output,
                                re.IGNORECASE
                            )
                        )
                    )

                    cves = [cve.upper() for cve in cves]

                    # ---------------------------------
                    # CVSS extraction
                    # ---------------------------------

                    cvss = self._extract_cvss(output)

                    # ---------------------------------
                    # Risk
                    # ---------------------------------

                    if cvss is not None:

                        if cvss >= 9.0:
                            risk = "CRITICAL"

                        elif cvss >= 7.0:
                            risk = "HIGH"

                        elif cvss >= 4.0:
                            risk = "MEDIUM"

                        else:
                            risk = "LOW"

                    else:
                        risk = "HIGH"

                    # ---------------------------------
                    # Title
                    # ---------------------------------

                    title = self._extract_title(output)

                    # ---------------------------------
                    # Impact & Remediation
                    # ---------------------------------

                    impact = self._nse_impact(
                        title,
                        script_id
                    )

                    remediation = self._nse_remediation(
                        title,
                        script_id,
                        service
                    )

                    findings.append({
                        "type": "NSE_FINDING",
                        "host": host["ip"],
                        "port": port["port"],
                        "protocol": port["protocol"],
                        "service": service,
                        "version": version,
                        "risk": risk,
                        "title": title,
                        "reason": (
                            f"NSE script {script_id} "
                            f"reported a vulnerability"
                        ),
                        "cves": cves,
                        "cvss": cvss,
                        "evidence": output,
                        "script": script_id,
                        "impact": impact,
                        "remediation": remediation
                    })

        return self._remove_duplicates(findings)

    # ---------------------------------
    # CVSS extraction
    # ---------------------------------

    def _extract_cvss(self, output):

        match = re.search(
            r"CVSS(?:\s+Score)?\s*:\s*"
            r"(10(?:\.0)?|[0-9](?:\.[0-9])?)",
            output,
            re.IGNORECASE
        )

        if match:
            return float(match.group(1))

        return None

    # ---------------------------------
    # NSE title
    # ---------------------------------

    def _extract_title(self, output):

        lines = output.splitlines()

        for line in lines:

            clean = line.strip()

            if not clean:
                continue

            upper = clean.upper()

            ignored = [
                "VULNERABLE:",
                "STATE:",
                "IDS:",
                "CHECK RESULTS:",
                "REFERENCES:",
                "DISCLOSURE DATE:",
                "EXPLOIT RESULTS:",
                "SHELL COMMAND:",
                "RESULTS:"
            ]

            if any(upper.startswith(x) for x in ignored):
                continue

            return clean

        return "NSE vulnerability detected"

    # ---------------------------------
    # Service impact
    # ---------------------------------

    def _service_impact(self, service, port):

        impacts = {

            "ftp":
                "File transfer service is exposed and may allow "
                "unauthorized access if insecurely configured.",

            "telnet":
                "Telnet provides remote access without modern "
                "encrypted transport protection.",

            "ssh":
                "An SSH service is exposed and should be restricted "
                "to trusted networks and securely configured.",

            "mysql":
                "Database service exposure increases the attack "
                "surface and may allow unauthorized database access.",

            "postgresql":
                "Database service exposure increases the attack "
                "surface and may allow unauthorized database access.",

            "vnc":
                "Remote desktop service exposure may permit "
                "unauthorized graphical access if weakly protected.",

            "netbios-ssn":
                "SMB/NetBIOS exposure can reveal network resources "
                "and increase lateral movement risk."
        }

        return impacts.get(
            service,
            "The exposed service increases the host's attack surface."
        )

    # ---------------------------------
    # Service remediation
    # ---------------------------------

    def _service_remediation(self, service, port):

        remediations = {

            "ftp":
                "Disable FTP where unnecessary or replace it with "
                "a secure file-transfer mechanism. Restrict access "
                "using firewall rules.",

            "telnet":
                "Disable Telnet and use SSH for remote administration.",

            "ssh":
                "Restrict SSH access to trusted networks, disable "
                "legacy authentication methods and keep the SSH "
                "implementation updated.",

            "mysql":
                "Restrict database access to trusted hosts and "
                "networks. Disable unnecessary external exposure.",

            "postgresql":
                "Restrict PostgreSQL access to trusted hosts and "
                "networks and keep the database software updated.",

            "vnc":
                "Restrict VNC access through firewall rules or VPN "
                "and enforce strong authentication.",

            "netbios-ssn":
                "Restrict SMB/NetBIOS exposure and disable unnecessary "
                "legacy protocols."
        }

        return remediations.get(
            service,
            "Restrict the service to trusted networks and disable "
            "it if it is not required."
        )

    # ---------------------------------
    # NSE impact
    # ---------------------------------

    def _nse_impact(self, title, script):

        text = f"{title} {script}".lower()

        if "backdoor" in text:
            return (
                "The detected backdoor may allow unauthorized "
                "remote access and system compromise."
            )

        if "remote code execution" in text:
            return (
                "Successful exploitation may allow an attacker "
                "to execute code remotely on the affected system."
            )

        if "poodle" in text:
            return (
                "Weak SSL/TLS protocol support may allow an attacker "
                "to recover protected information through a "
                "man-in-the-middle attack."
            )

        if "diffie-hellman" in text:
            return (
                "Weak Diffie-Hellman parameters may reduce the "
                "security of encrypted communications."
            )

        if "ccs injection" in text:
            return (
                "A vulnerable TLS implementation may allow an "
                "attacker to interfere with the TLS handshake."
            )

        return (
            "The detected vulnerability may allow an attacker to "
            "compromise confidentiality, integrity or availability "
            "depending on the affected service and configuration."
        )

    # ---------------------------------
    # NSE remediation
    # ---------------------------------

    def _nse_remediation(self, title, script, service):

        text = f"{title} {script}".lower()

        if "backdoor" in text:
            return (
                "Remove or upgrade the affected software immediately. "
                "Investigate the host for signs of unauthorized access "
                "and rebuild the service from a trusted source if required."
            )

        if "poodle" in text:
            return (
                "Disable SSLv3 and legacy protocols. Configure the "
                "service to use modern TLS versions and strong cipher suites."
            )

        if "diffie-hellman" in text:
            return (
                "Disable weak or export-grade Diffie-Hellman parameters "
                "and configure stronger cryptographic groups."
            )

        if "ccs injection" in text:
            return (
                "Upgrade the affected TLS implementation to a patched "
                "version and restart the affected service."
            )

        if "remote code execution" in text:
            return (
                "Upgrade or reconfigure the affected service and "
                "restrict network access until remediation is complete."
            )

        return (
            f"Upgrade or securely reconfigure the affected "
            f"{service} service and restrict unnecessary network exposure."
        )

    # ---------------------------------
    # Remove duplicates
    # ---------------------------------

    def _remove_duplicates(self, findings):

        unique_findings = []
        seen = set()

        for finding in findings:

            key = (
                finding["type"],
                finding["host"],
                finding["port"],
                finding["title"],
                tuple(finding["cves"])
            )

            if key not in seen:

                seen.add(key)
                unique_findings.append(finding)

        return unique_findings
