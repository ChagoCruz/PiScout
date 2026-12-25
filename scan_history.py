"""SQLite storage and queries for PiScout's saved network scan results."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


DATABASE_PATH = (
    Path.home() / ".local" / "share" / "piscout" / "piscout.sqlite3"
)


def _connect():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(DATABASE_PATH), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS scan_networks (
            network_id INTEGER PRIMARY KEY AUTOINCREMENT,
            network_key TEXT NOT NULL UNIQUE,
            ssid TEXT NOT NULL,
            subnet TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            network_id INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            FOREIGN KEY (network_id) REFERENCES scan_networks(network_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scan_hosts (
            host_id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            name TEXT,
            hostname TEXT,
            mac TEXT,
            vendor TEXT,
            status TEXT,
            UNIQUE (session_id, ip),
            FOREIGN KEY (session_id) REFERENCES scan_sessions(session_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scan_ports (
            port_id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            state TEXT NOT NULL,
            service TEXT,
            product TEXT,
            version TEXT,
            extra_info TEXT,
            cpe TEXT,
            cpes_json TEXT NOT NULL DEFAULT '[]',
            scanned_at TEXT NOT NULL,
            UNIQUE (host_id, port, protocol),
            FOREIGN KEY (host_id) REFERENCES scan_hosts(host_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scan_port_cves (
            port_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            cpe TEXT,
            matched_at TEXT NOT NULL,
            PRIMARY KEY (port_id, cve_id),
            FOREIGN KEY (port_id) REFERENCES scan_ports(port_id)
                ON DELETE CASCADE,
            FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id)
        );
        """
    )
    return connection


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_scan_session(ssid, subnet, hosts):
    """Save discovered hosts and return the new scan session ID."""
    subnet = str(subnet or "Unknown subnet")
    ssid = str(ssid or "").strip()
    if not ssid or ssid.lower() in ("not connected", "disconnected"):
        ssid = "Network " + subnet

    network_key = f"{ssid}\x1f{subnet}"
    timestamp = _now()
    connection = _connect()
    try:
        with connection:
            connection.execute(
                """
                INSERT INTO scan_networks
                    (network_key, ssid, subnet, last_seen)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(network_key) DO UPDATE SET
                    last_seen = excluded.last_seen
                """,
                (network_key, ssid, subnet, timestamp),
            )
            network = connection.execute(
                "SELECT network_id FROM scan_networks WHERE network_key = ?",
                (network_key,),
            ).fetchone()
            cursor = connection.execute(
                "INSERT INTO scan_sessions (network_id, started_at) VALUES (?, ?)",
                (network["network_id"], timestamp),
            )
            session_id = cursor.lastrowid

            for host in hosts or []:
                connection.execute(
                    """
                    INSERT INTO scan_hosts (
                        session_id, ip, name, hostname, mac, vendor, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        host.get("ip", ""),
                        host.get("name"),
                        host.get("hostname"),
                        host.get("mac"),
                        host.get("vendor"),
                        host.get("status"),
                    ),
                )
        return session_id
    finally:
        connection.close()


def save_port_scan(session_id, host, result):
    """Save a host's port scan, replacing that session's previous port data."""
    if session_id is None:
        return

    connection = _connect()
    timestamp = _now()
    try:
        with connection:
            row = connection.execute(
                "SELECT host_id FROM scan_hosts WHERE session_id = ? AND ip = ?",
                (session_id, host.get("ip", "")),
            ).fetchone()
            if row is None:
                return
            host_id = row["host_id"]

            for port in result.get("ports", []):
                protocol = port.get("protocol", "tcp")
                old = connection.execute(
                    """
                    SELECT port_id, cpe FROM scan_ports
                    WHERE host_id = ? AND port = ? AND protocol = ?
                    """,
                    (host_id, port.get("port"), protocol),
                ).fetchone()
                cpe = port.get("cpe")
                if old is not None and old["cpe"] != cpe:
                    connection.execute(
                        "DELETE FROM scan_port_cves WHERE port_id = ?",
                        (old["port_id"],),
                    )

                connection.execute(
                    """
                    INSERT INTO scan_ports (
                        host_id, port, protocol, state, service, product,
                        version, extra_info, cpe, cpes_json, scanned_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(host_id, port, protocol) DO UPDATE SET
                        state = excluded.state,
                        service = excluded.service,
                        product = excluded.product,
                        version = excluded.version,
                        extra_info = excluded.extra_info,
                        cpe = excluded.cpe,
                        cpes_json = excluded.cpes_json,
                        scanned_at = excluded.scanned_at
                    """,
                    (
                        host_id,
                        int(port.get("port", 0)),
                        protocol,
                        port.get("state", "unknown"),
                        port.get("service", "unknown"),
                        port.get("product", ""),
                        port.get("version", ""),
                        port.get("extra_info", ""),
                        cpe,
                        json.dumps(port.get("cpes", [])),
                        timestamp,
                    ),
                )

            # Remove rows for ports that were not present in the new scan.
            scanned_ports = {
                (int(port.get("port", 0)), port.get("protocol", "tcp"))
                for port in result.get("ports", [])
            }
            saved_ports = connection.execute(
                "SELECT port_id, port, protocol FROM scan_ports WHERE host_id = ?",
                (host_id,),
            ).fetchall()
            for saved in saved_ports:
                if (saved["port"], saved["protocol"]) not in scanned_ports:
                    connection.execute(
                        "DELETE FROM scan_ports WHERE port_id = ?",
                        (saved["port_id"],),
                    )
    finally:
        connection.close()


def save_port_cve_matches(session_id, ip, port, protocol, cpe, cves):
    """Attach NVD matches to a saved scan's host and port."""
    if session_id is None:
        return

    connection = _connect()
    try:
        with connection:
            row = connection.execute(
                """
                SELECT ports.port_id
                FROM scan_ports AS ports
                JOIN scan_hosts AS hosts ON hosts.host_id = ports.host_id
                WHERE hosts.session_id = ? AND hosts.ip = ?
                    AND ports.port = ? AND ports.protocol = ?
                """,
                (session_id, ip, int(port), protocol),
            ).fetchone()
            if row is None:
                return
            port_id = row["port_id"]
            connection.execute(
                "DELETE FROM scan_port_cves WHERE port_id = ?", (port_id,)
            )
            timestamp = _now()
            for cve in cves or []:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO scan_port_cves
                        (port_id, cve_id, cpe, matched_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (port_id, cve.get("cve_id"), cpe, timestamp),
                )
    finally:
        connection.close()


def get_networks_with_results():
    """List networks with open-port results from their latest matching scan."""
    connection = _connect()
    try:
        rows = connection.execute(
            """
            SELECT
                networks.network_id,
                networks.ssid,
                networks.subnet,
                sessions.session_id,
                sessions.started_at,
                COUNT(DISTINCT hosts.host_id) AS host_count
            FROM scan_networks AS networks
            JOIN scan_sessions AS sessions
                ON sessions.network_id = networks.network_id
            JOIN scan_hosts AS hosts ON hosts.session_id = sessions.session_id
            JOIN scan_ports AS ports ON ports.host_id = hosts.host_id
            WHERE ports.state = 'open'
                AND sessions.session_id = (
                    SELECT newer.session_id
                    FROM scan_sessions AS newer
                    WHERE newer.network_id = networks.network_id
                        AND EXISTS (
                            SELECT 1
                            FROM scan_hosts AS newer_hosts
                            JOIN scan_ports AS newer_ports
                                ON newer_ports.host_id = newer_hosts.host_id
                            WHERE newer_hosts.session_id = newer.session_id
                                AND newer_ports.state = 'open'
                        )
                    ORDER BY newer.started_at DESC
                    LIMIT 1
                )
            GROUP BY
                networks.network_id, networks.ssid, networks.subnet,
                sessions.session_id, sessions.started_at
            ORDER BY sessions.started_at DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def get_hosts_with_open_ports(session_id):
    """List hosts in one saved scan session that have open ports."""
    connection = _connect()
    try:
        rows = connection.execute(
            """
            SELECT
                hosts.*,
                COUNT(DISTINCT ports.port_id) AS open_port_count,
                COUNT(DISTINCT matches.cve_id) AS cve_count
            FROM scan_hosts AS hosts
            JOIN scan_ports AS ports ON ports.host_id = hosts.host_id
                AND ports.state = 'open'
            LEFT JOIN scan_port_cves AS matches
                ON matches.port_id = ports.port_id
            WHERE hosts.session_id = ?
            GROUP BY hosts.host_id
            ORDER BY hosts.name, hosts.ip
            """,
            (session_id,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def get_host_dashboard(session_id, host_id):
    """Return one saved host and its open ports with any saved CVE records."""
    connection = _connect()
    try:
        host_row = connection.execute(
            "SELECT * FROM scan_hosts WHERE session_id = ? AND host_id = ?",
            (session_id, host_id),
        ).fetchone()
        if host_row is None:
            return None

        host = dict(host_row)
        ports = connection.execute(
            """
            SELECT * FROM scan_ports
            WHERE host_id = ? AND state = 'open'
            ORDER BY port, protocol
            """,
            (host_id,),
        ).fetchall()

        has_cve_records = connection.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'cve_records'
            """
        ).fetchone() is not None

        dashboard_ports = []
        for port_row in ports:
            port = dict(port_row)
            port["cpes"] = json.loads(port.pop("cpes_json", "[]"))
            if has_cve_records:
                cve_rows = connection.execute(
                    """
                    SELECT records.*
                    FROM scan_port_cves AS matches
                    JOIN cve_records AS records
                        ON records.cve_id = matches.cve_id
                    WHERE matches.port_id = ?
                    ORDER BY
                        CASE records.severity
                            WHEN 'CRITICAL' THEN 0
                            WHEN 'HIGH' THEN 1
                            WHEN 'MEDIUM' THEN 2
                            WHEN 'LOW' THEN 3
                            ELSE 4
                        END,
                        records.cve_id
                    """,
                    (port["port_id"],),
                ).fetchall()
                port["cves"] = []
                for cve_row in cve_rows:
                    cve = dict(cve_row)
                    cve["cwes"] = json.loads(cve.pop("cwes_json", "[]"))
                    cve["references"] = json.loads(
                        cve.pop("references_json", "[]")
                    )
                    cve.pop("raw_json", None)
                    port["cves"].append(cve)
            else:
                port["cves"] = []
            dashboard_ports.append(port)

        host["ports"] = dashboard_ports
        return host
    finally:
        connection.close()
