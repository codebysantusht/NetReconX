import subprocess
from pathlib import Path


class NmapScanner:

    def __init__(self, output_dir="scans"):

        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    def scan(self, target):

        output_file = self.output_dir / "scan.xml"

        command = [
            "nmap",

            # Service/version detection
            "-sV",

            # Increase version detection intensity
            "--version-intensity", "9",

            # Run vulnerability NSE scripts
            "--script", "vuln",

            # XML output
            "-oX", str(output_file),

            target
        ]

        print(f"[+] Scanning target: {target}")
        print(
            "[+] Running Nmap with "
            "intensive service detection and NSE..."
        )
        print("[+] This may take some time...")

        try:

            result = subprocess.run(
                command,
                capture_output=True,
                text=True
            )

        except FileNotFoundError:

            print(
                "[-] Nmap is not installed "
                "or not available in PATH"
            )

            return None

        except Exception as error:

            print(
                f"[-] Failed to execute Nmap: {error}"
            )

            return None

        if result.returncode != 0:

            print("[-] Nmap scan failed")

            if result.stderr:
                print(result.stderr)

            return None

        print("[+] Scan completed")

        print(
            f"[+] Results saved to: "
            f"{output_file}"
        )

        return output_file
