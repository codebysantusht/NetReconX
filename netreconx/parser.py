import xml.etree.ElementTree as ET


class NmapParser:

    def __init__(self, xml_file):

        self.xml_file = xml_file

    def parse(self):

        tree = ET.parse(
            self.xml_file
        )

        root = tree.getroot()

        results = []

        # ---------------------------------
        # Parse hosts
        # ---------------------------------

        for host in root.findall("host"):

            # ---------------------------------
            # Host status
            # ---------------------------------

            status_element = host.find("status")

            if status_element is not None:

                status = status_element.get(
                    "state",
                    "unknown"
                )

            else:

                status = "unknown"

            # ---------------------------------
            # IP address
            # ---------------------------------

            ip_address = "unknown"

            for address in host.findall("address"):

                address_type = address.get(
                    "addrtype"
                )

                if address_type == "ipv4":

                    ip_address = address.get(
                        "addr",
                        "unknown"
                    )

                    break

            # ---------------------------------
            # Ports
            # ---------------------------------

            ports = []

            ports_element = host.find("ports")

            if ports_element is not None:

                for port in ports_element.findall("port"):

                    port_number = port.get(
                        "portid",
                        "unknown"
                    )

                    protocol = port.get(
                        "protocol",
                        "unknown"
                    )

                    # ---------------------------------
                    # Port state
                    # ---------------------------------

                    state_element = port.find(
                        "state"
                    )

                    if state_element is not None:

                        state = state_element.get(
                            "state",
                            "unknown"
                        )

                    else:

                        state = "unknown"

                    # ---------------------------------
                    # Service information
                    # ---------------------------------

                    service_element = port.find(
                        "service"
                    )

                    service_name = "unknown"
                    product = ""
                    version = ""
                    extra_info = ""

                    if service_element is not None:

                        service_name = (
                            service_element.get(
                                "name",
                                "unknown"
                            )
                        )

                        product = (
                            service_element.get(
                                "product",
                                ""
                            )
                        )

                        version = (
                            service_element.get(
                                "version",
                                ""
                            )
                        )

                        extra_info = (
                            service_element.get(
                                "extrainfo",
                                ""
                            )
                        )

                    # ---------------------------------
                    # Build readable version
                    # ---------------------------------

                    version_parts = []

                    if product:
                        version_parts.append(
                            product
                        )

                    if version:
                        version_parts.append(
                            version
                        )

                    if extra_info:
                        version_parts.append(
                            f"({extra_info})"
                        )

                    if version_parts:

                        version_string = " ".join(
                            version_parts
                        )

                    else:

                        version_string = "Unknown"

                    # ---------------------------------
                    # NSE scripts
                    # ---------------------------------

                    scripts = []

                    for script in port.findall(
                        "script"
                    ):

                        script_id = script.get(
                            "id",
                            "unknown"
                        )

                        script_output = script.get(
                            "output",
                            ""
                        )

                        scripts.append({
                            "id": script_id,
                            "output": script_output
                        })

                    # ---------------------------------
                    # Store port
                    # ---------------------------------

                    ports.append({

                        "port": port_number,

                        "protocol": protocol,

                        "state": state,

                        "service": service_name,

                        "version": version_string,

                        "scripts": scripts
                    })

            # ---------------------------------
            # Store host
            # ---------------------------------

            results.append({

                "ip": ip_address,

                "status": status,

                "ports": ports
            })

        return results
