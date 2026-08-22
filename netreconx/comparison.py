class ScanComparator:

    # ---------------------------------
    # Create port map
    # ---------------------------------

    def _port_map(self, ports):

        port_map = {}

        for row in ports:

            host = row[0]
            port = row[1]
            protocol = row[2]
            state = row[3]
            service = row[4]
            version = row[5]

            key = (
                host,
                port,
                protocol
            )

            port_map[key] = {
                "state": state,
                "service": service,
                "version": version
            }

        return port_map

    # ---------------------------------
    # Compare ports
    # ---------------------------------

    def compare_ports(
        self,
        previous_ports,
        current_ports
    ):

        previous_map = self._port_map(
            previous_ports
        )

        current_map = self._port_map(
            current_ports
        )

        previous_keys = set(
            previous_map.keys()
        )

        current_keys = set(
            current_map.keys()
        )

        # ---------------------------------
        # New ports
        # ---------------------------------

        new_ports = []

        for key in sorted(
            current_keys - previous_keys
        ):

            data = current_map[key]

            new_ports.append({
                "host": key[0],
                "port": key[1],
                "protocol": key[2],
                "service": data["service"],
                "version": data["version"]
            })

        # ---------------------------------
        # Removed ports
        # ---------------------------------

        removed_ports = []

        for key in sorted(
            previous_keys - current_keys
        ):

            data = previous_map[key]

            removed_ports.append({
                "host": key[0],
                "port": key[1],
                "protocol": key[2],
                "service": data["service"],
                "version": data["version"]
            })

        # ---------------------------------
        # Service / version changes
        # ---------------------------------

        changed_services = []

        common_ports = (
            previous_keys &
            current_keys
        )

        for key in sorted(common_ports):

            previous = previous_map[key]
            current = current_map[key]

            service_changed = (
                previous["service"]
                != current["service"]
            )

            version_changed = (
                previous["version"]
                != current["version"]
            )

            state_changed = (
                previous["state"]
                != current["state"]
            )

            if (
                service_changed
                or version_changed
                or state_changed
            ):

                changed_services.append({
                    "host": key[0],
                    "port": key[1],
                    "protocol": key[2],

                    "old_state":
                        previous["state"],

                    "new_state":
                        current["state"],

                    "old_service":
                        previous["service"],

                    "new_service":
                        current["service"],

                    "old_version":
                        previous["version"],

                    "new_version":
                        current["version"]
                })

        return {
            "new_ports": new_ports,

            "removed_ports":
                removed_ports,

            "changed_services":
                changed_services
        }

    # ---------------------------------
    # Compare vulnerabilities
    # ---------------------------------

    def compare_findings(
        self,
        previous_findings,
        current_findings
    ):

        # Use stable vulnerability identity.
        #
        # Host + port + title + CVEs
        #
        # Version changes should NOT make
        # a vulnerability appear new.

        def finding_key(row):

            host = row[0]
            port = row[1]
            finding_type = row[2]
            title = row[4]
            cves = row[7]

            return (
                host,
                port,
                finding_type,
                title,
                cves
            )

        previous_map = {}

        for row in previous_findings:

            key = finding_key(row)

            previous_map[key] = row

        current_map = {}

        for row in current_findings:

            key = finding_key(row)

            current_map[key] = row

        previous_keys = set(
            previous_map.keys()
        )

        current_keys = set(
            current_map.keys()
        )

        # ---------------------------------
        # New findings
        # ---------------------------------

        new_findings = []

        for key in sorted(
            current_keys - previous_keys
        ):

            row = current_map[key]

            new_findings.append({
                "host": row[0],
                "port": row[1],
                "type": row[2],
                "risk": row[3],
                "title": row[4],
                "service": row[5],
                "version": row[6],
                "cves": row[7]
            })

        # ---------------------------------
        # Resolved findings
        # ---------------------------------

        resolved_findings = []

        for key in sorted(
            previous_keys - current_keys
        ):

            row = previous_map[key]

            resolved_findings.append({
                "host": row[0],
                "port": row[1],
                "type": row[2],
                "risk": row[3],
                "title": row[4],
                "service": row[5],
                "version": row[6],
                "cves": row[7]
            })

        return {
            "new_findings":
                new_findings,

            "resolved_findings":
                resolved_findings
        }
