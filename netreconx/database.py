import sqlite3
import json
from pathlib import Path
from datetime import datetime


class ScanDatabase:

    def __init__(self, db_path="scans/netreconx.db"):

        self.db_path = Path(db_path)

        self.db_path.parent.mkdir(
            exist_ok=True
        )

        self.connection = sqlite3.connect(
            self.db_path
        )

        self._create_tables()

    # ---------------------------------
    # Create database tables
    # ---------------------------------

    def _create_tables(self):

        cursor = self.connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                host TEXT,
                port TEXT,
                protocol TEXT,
                state TEXT,
                service TEXT,
                version TEXT,

                FOREIGN KEY(scan_id)
                REFERENCES scans(id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                host TEXT,
                port TEXT,
                type TEXT,
                risk TEXT,
                title TEXT,
                service TEXT,
                version TEXT,
                cves TEXT,

                FOREIGN KEY(scan_id)
                REFERENCES scans(id)
            )
        """)

        self.connection.commit()

    # ---------------------------------
    # Save complete scan
    # ---------------------------------

    def save_scan(
        self,
        target,
        results,
        findings
    ):

        cursor = self.connection.cursor()

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        cursor.execute(
            """
            INSERT INTO scans
            (target, timestamp)
            VALUES (?, ?)
            """,
            (
                target,
                timestamp
            )
        )

        scan_id = cursor.lastrowid

        # ---------------------------------
        # Save ports
        # ---------------------------------

        for host in results:

            for port in host["ports"]:

                cursor.execute(
                    """
                    INSERT INTO ports
                    (
                        scan_id,
                        host,
                        port,
                        protocol,
                        state,
                        service,
                        version
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        host["ip"],
                        port["port"],
                        port["protocol"],
                        port["state"],
                        port["service"],
                        str(port["version"])
                    )
                )

        # ---------------------------------
        # Save findings
        # ---------------------------------

        for finding in findings:

            cursor.execute(
                """
                INSERT INTO findings
                (
                    scan_id,
                    host,
                    port,
                    type,
                    risk,
                    title,
                    service,
                    version,
                    cves
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    finding["host"],
                    finding["port"],
                    finding["type"],
                    finding["risk"],
                    finding["title"],
                    finding["service"],
                    str(finding["version"]),
                    json.dumps(
                        finding["cves"]
                    )
                )
            )

        self.connection.commit()

        return scan_id

    # ---------------------------------
    # Get scan details
    # ---------------------------------

    def get_scan(self, scan_id):

        cursor = self.connection.cursor()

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

        return cursor.fetchone()

    # ---------------------------------
    # Get previous scan
    # ---------------------------------

    def get_previous_scan(
        self,
        target,
        current_scan_id
    ):

        cursor = self.connection.cursor()

        cursor.execute(
            """
            SELECT id, timestamp
            FROM scans
            WHERE target = ?
            AND id < ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (
                target,
                current_scan_id
            )
        )

        return cursor.fetchone()

    # ---------------------------------
    # Get ports for scan
    # ---------------------------------

    def get_ports(
        self,
        scan_id
    ):

        cursor = self.connection.cursor()

        cursor.execute(
            """
            SELECT
                host,
                port,
                protocol,
                state,
                service,
                version
            FROM ports
            WHERE scan_id = ?
            """,
            (scan_id,)
        )

        return cursor.fetchall()

    # ---------------------------------
    # Get findings for scan
    # ---------------------------------

    def get_findings(
        self,
        scan_id
    ):

        cursor = self.connection.cursor()

        cursor.execute(
            """
            SELECT
                host,
                port,
                type,
                risk,
                title,
                service,
                version,
                cves
            FROM findings
            WHERE scan_id = ?
            """,
            (scan_id,)
        )

        return cursor.fetchall()

    # ---------------------------------
    # Get scan history
    # ---------------------------------

    def get_scan_history(
        self,
        target=None
    ):

        cursor = self.connection.cursor()

        if target:

            cursor.execute(
                """
                SELECT
                    s.id,
                    s.target,
                    s.timestamp,
                    COUNT(DISTINCT p.id)
                        AS port_count,
                    COUNT(DISTINCT f.id)
                        AS finding_count
                FROM scans s

                LEFT JOIN ports p
                    ON s.id = p.scan_id

                LEFT JOIN findings f
                    ON s.id = f.scan_id

                WHERE s.target = ?

                GROUP BY s.id

                ORDER BY s.id DESC
                """,
                (target,)
            )

        else:

            cursor.execute(
                """
                SELECT
                    s.id,
                    s.target,
                    s.timestamp,
                    COUNT(DISTINCT p.id)
                        AS port_count,
                    COUNT(DISTINCT f.id)
                        AS finding_count
                FROM scans s

                LEFT JOIN ports p
                    ON s.id = p.scan_id

                LEFT JOIN findings f
                    ON s.id = f.scan_id

                GROUP BY s.id

                ORDER BY s.id DESC
                """
            )

        return cursor.fetchall()

    # ---------------------------------
    # Get dashboard statistics
    # ---------------------------------

    def get_dashboard_stats(self):

        cursor = self.connection.cursor()

        # ---------------------------------
        # Total scans
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM scans
            """
        )

        total_scans = cursor.fetchone()[0]

        # ---------------------------------
        # Total ports
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM ports
            WHERE state = 'open'
            """
        )

        total_open_ports = cursor.fetchone()[0]

        # ---------------------------------
        # Total findings
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM findings
            """
        )

        total_findings = cursor.fetchone()[0]

        # ---------------------------------
        # Critical findings
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM findings
            WHERE risk = 'CRITICAL'
            """
        )

        critical = cursor.fetchone()[0]

        # ---------------------------------
        # High findings
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM findings
            WHERE risk = 'HIGH'
            """
        )

        high = cursor.fetchone()[0]

        # ---------------------------------
        # Medium findings
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM findings
            WHERE risk = 'MEDIUM'
            """
        )

        medium = cursor.fetchone()[0]

        # ---------------------------------
        # Low findings
        # ---------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM findings
            WHERE risk = 'LOW'
            """
        )

        low = cursor.fetchone()[0]

        return {
            "total_scans": total_scans,
            "total_open_ports": total_open_ports,
            "total_findings": total_findings,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low
        }

    # ---------------------------------
    # Close database
    # ---------------------------------

    def close(self):

        self.connection.close()
