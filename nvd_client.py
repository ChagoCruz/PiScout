"""Small NVD CVE API client with a persistent SQLite response cache."""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DATABASE_PATH = (
    Path.home() / ".local" / "share" / "piscout" / "piscout.sqlite3"
)
CACHE_TTL = timedelta(days=1)
REQUEST_TIMEOUT = 25
USER_AGENT = "PiScout/0.9 (NVD CVE lookup)"


class NVDLookupError(RuntimeError):
    """Raised when an NVD lookup cannot be completed."""


def normalize_cpe(cpe):
    """Return a CPE 2.3 name suitable for NVD's cpeName parameter.

    Nmap may report either CPE 2.3 names or the older CPE 2.2 URI form.
    Older names are converted by filling unspecified components with '*'.
    """
    if not cpe:
        raise NVDLookupError("Nmap did not report a CPE for this service")

    cpe = cpe.strip()
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
    elif cpe.startswith("cpe:/"):
        components = cpe[5:].split(":")
        if len(components) < 4:
            raise NVDLookupError("Nmap returned an incomplete CPE")
        components.extend(["*"] * (11 - len(components)))
        parts = ["cpe", "2.3"] + components
    else:
        raise NVDLookupError("Nmap returned an unsupported CPE format")

    if len(parts) != 13 or any(not item for item in parts[2:]):
        raise NVDLookupError("Nmap returned a malformed CPE")
    if any(parts[index] == "*" for index in (2, 3, 4, 5)):
        raise NVDLookupError("CPE needs product and version details")
    return ":".join(parts)


def _connect():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(DATABASE_PATH), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS cve_records (
            cve_id TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            published TEXT,
            last_modified TEXT,
            cvss_version TEXT,
            cvss_score REAL,
            severity TEXT,
            vector TEXT,
            cwes_json TEXT NOT NULL,
            references_json TEXT NOT NULL,
            raw_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cpe_queries (
            cpe TEXT PRIMARY KEY,
            checked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cpe_cves (
            cpe TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            PRIMARY KEY (cpe, cve_id),
            FOREIGN KEY (cve_id) REFERENCES cve_records(cve_id)
        );
        """
    )
    return connection


def _cached_results(connection, cpe):
    row = connection.execute(
        "SELECT checked_at FROM cpe_queries WHERE cpe = ?", (cpe,)
    ).fetchone()
    if row is None:
        return None

    checked_at = datetime.fromisoformat(row["checked_at"])
    if datetime.now(timezone.utc) - checked_at > CACHE_TTL:
        return None

    records = connection.execute(
        """
        SELECT records.*
        FROM cve_records AS records
        JOIN cpe_cves AS links ON links.cve_id = records.cve_id
        WHERE links.cpe = ?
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
        (cpe,),
    ).fetchall()
    return [_row_to_result(record) for record in records]


def _row_to_result(row):
    return {
        "cve_id": row["cve_id"],
        "description": row["description"],
        "published": row["published"],
        "last_modified": row["last_modified"],
        "cvss_version": row["cvss_version"],
        "cvss_score": row["cvss_score"],
        "severity": row["severity"] or "UNSCORED",
        "vector": row["vector"],
        "cwes": json.loads(row["cwes_json"]),
        "references": json.loads(row["references_json"]),
    }


def _english_description(cve):
    for item in cve.get("descriptions", []):
        if item.get("lang") == "en" and item.get("value"):
            return item["value"]
    return "No English description is available."


def _cvss_details(cve):
    metrics = cve.get("metrics", {})
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        metric = next(
            (entry for entry in entries if entry.get("type") == "Primary"),
            entries[0],
        )
        data = metric.get("cvssData", {})
        return (
            version,
            data.get("baseScore"),
            data.get("baseSeverity") or metric.get("baseSeverity"),
            data.get("vectorString"),
        )
    return None, None, None, None


def _normalise_cve(vulnerability):
    cve = vulnerability.get("cve", {})
    version, score, severity, vector = _cvss_details(cve)
    cwes = []
    for weakness in cve.get("weaknesses", []):
        for description in weakness.get("description", []):
            value = description.get("value")
            if value and value not in cwes:
                cwes.append(value)

    references = [
        reference.get("url")
        for reference in cve.get("references", [])
        if reference.get("url")
    ]
    return {
        "cve_id": cve.get("id"),
        "description": _english_description(cve),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "cvss_version": version,
        "cvss_score": score,
        "severity": (severity or "UNSCORED").upper(),
        "vector": vector,
        "cwes": cwes,
        "references": references,
        "raw_json": json.dumps(cve, separators=(",", ":")),
    }


def _fetch_from_nvd(cpe):
    parameters = urlencode([
        ("cpeName", cpe),
        ("isVulnerable", ""),
        ("resultsPerPage", "2000"),
    ])
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    request = Request(f"{NVD_CVE_URL}?{parameters}", headers=headers)
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        if error.code in (403, 429):
            raise NVDLookupError(
                "NVD rate limit reached; wait and try again"
            ) from error
        raise NVDLookupError(f"NVD returned HTTP {error.code}") from error
    except (URLError, TimeoutError, OSError) as error:
        raise NVDLookupError("Could not reach the NVD API") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NVDLookupError("NVD returned an invalid response") from error

    return [
        _normalise_cve(item)
        for item in payload.get("vulnerabilities", [])
        if item.get("cve", {}).get("id")
    ]


def lookup_cves_for_cpe(raw_cpe):
    """Get current NVD matches, or return the one-day SQLite cache.

    Returns ``(records, from_cache)``. Cached empty results are retained too,
    preventing repeated requests when NVD has no matches for a CPE.
    """
    cpe = normalize_cpe(raw_cpe)
    connection = _connect()
    try:
        cached = _cached_results(connection, cpe)
        if cached is not None:
            return cached, True

        records = _fetch_from_nvd(cpe)
        checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with connection:
            connection.execute("DELETE FROM cpe_cves WHERE cpe = ?", (cpe,))
            for record in records:
                connection.execute(
                    """
                    INSERT INTO cve_records (
                        cve_id, description, published, last_modified,
                        cvss_version, cvss_score, severity, vector,
                        cwes_json, references_json, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        description = excluded.description,
                        published = excluded.published,
                        last_modified = excluded.last_modified,
                        cvss_version = excluded.cvss_version,
                        cvss_score = excluded.cvss_score,
                        severity = excluded.severity,
                        vector = excluded.vector,
                        cwes_json = excluded.cwes_json,
                        references_json = excluded.references_json,
                        raw_json = excluded.raw_json
                    """,
                    (
                        record["cve_id"], record["description"],
                        record["published"], record["last_modified"],
                        record["cvss_version"], record["cvss_score"],
                        record["severity"], record["vector"],
                        json.dumps(record["cwes"]),
                        json.dumps(record["references"]),
                        record["raw_json"],
                    ),
                )
                connection.execute(
                    "INSERT OR IGNORE INTO cpe_cves (cpe, cve_id) VALUES (?, ?)",
                    (cpe, record["cve_id"]),
                )

            connection.execute(
                """
                INSERT INTO cpe_queries (cpe, checked_at) VALUES (?, ?)
                ON CONFLICT(cpe) DO UPDATE SET checked_at = excluded.checked_at
                """,
                (cpe, checked_at),
            )
        return records, False
    finally:
        connection.close()
