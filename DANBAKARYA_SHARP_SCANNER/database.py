from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from logger import APP_DATA_DIR

DEFAULT_DATABASE = APP_DATA_DIR / "scanner.sqlite3"


class ScannerDatabase:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else DEFAULT_DATABASE
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=15)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    threat_count INTEGER
                );
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS system_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vulnerability_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    observed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS application_inventory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL DEFAULT '',
                    publisher TEXT NOT NULL DEFAULT '',
                    install_date TEXT NOT NULL DEFAULT '',
                    install_location TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    scanned_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS user_preferences (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS repair_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS performance_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cpu_percent REAL,
                    memory_percent REAL,
                    disk_percent REAL,
                    upload_bytes_per_second REAL,
                    download_bytes_per_second REAL,
                    sampled_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            inventory_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(application_inventory)")
            }
            if "install_location" not in inventory_columns:
                connection.execute(
                    "ALTER TABLE application_inventory ADD COLUMN "
                    "install_location TEXT NOT NULL DEFAULT ''"
                )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def record_scan(self, scan_type: str, status: str, summary: str = "") -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO scan_history (scan_type, status, summary, started_at) "
                "VALUES (?, ?, ?, ?)",
                (scan_type, status, summary, self._now()),
            )
            return int(cursor.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        status: str,
        summary: str,
        threat_count: int | None = None,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE scan_history SET status = ?, summary = ?, completed_at = ?, "
                "threat_count = ? WHERE id = ?",
                (status, summary, self._now(), threat_count, scan_id),
            )

    def recent_scans(self, limit: int = 20) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, scan_type, status, summary, started_at, completed_at, "
                "threat_count FROM scan_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_security_event(
        self, event_type: str, severity: str, details: str
    ) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO security_events "
                "(event_type, severity, details, created_at) VALUES (?, ?, ?, ?)",
                (event_type, severity, details, self._now()),
            )
            return int(cursor.lastrowid)

    def recent_security_events(self, limit: int = 30) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, event_type, severity, details, created_at "
                "FROM security_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def security_timeline(
        self,
        limit: int = 500,
        category: str = "All",
        severity: str = "All",
        search: str = "",
    ) -> list[dict[str, object]]:
        if not 1 <= limit <= 500:
            raise ValueError("Timeline limit must be between 1 and 500.")
        if category not in {"All", "Scan", "Security", "Repair"}:
            raise ValueError("Unsupported timeline category.")

        records: list[dict[str, object]] = []
        if category in {"All", "Scan"}:
            for item in self.recent_scans(limit):
                records.append(
                    {
                        "timestamp": item.get("started_at", ""),
                        "category": "Scan",
                        "severity": "Informational",
                        "title": str(item.get("scan_type", "Scan")),
                        "details": (
                            f"Status: {item.get('status', 'Not Available')}; "
                            f"{item.get('summary', '')}"
                        ),
                        "source": "Local scan history",
                        "reference_id": item.get("id"),
                    }
                )
        if category in {"All", "Security"}:
            for item in self.recent_security_events(limit):
                records.append(
                    {
                        "timestamp": item.get("created_at", ""),
                        "category": "Security",
                        "severity": item.get("severity", "Not Available"),
                        "title": str(item.get("event_type", "Security event")),
                        "details": str(item.get("details", "")),
                        "source": "Local security events",
                        "reference_id": item.get("id"),
                    }
                )
        if category in {"All", "Repair"}:
            for item in self.recent_repairs(limit):
                records.append(
                    {
                        "timestamp": item.get("created_at", ""),
                        "category": "Repair",
                        "severity": (
                            "Warning"
                            if str(item.get("status", "")).lower()
                            in {"failed", "blocked", "cancelled", "canceled"}
                            else "Informational"
                        ),
                        "title": str(item.get("operation", "Repair")),
                        "details": (
                            f"Status: {item.get('status', 'Not Available')}; "
                            f"{item.get('details', '')}"
                        ),
                        "source": "Local repair history",
                        "reference_id": item.get("id"),
                    }
                )

        query = search.strip().casefold()
        if severity != "All":
            records = [
                item for item in records if str(item["severity"]) == severity
            ]
        if query:
            records = [
                item
                for item in records
                if query in " ".join(
                    str(item[key])
                    for key in ("timestamp", "category", "severity", "title", "details", "source")
                ).casefold()
            ]
        records.sort(
            key=lambda item: str(item["timestamp"]),
            reverse=True,
        )
        return records[:limit]

    def save_report(self, category: str, payload: object) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO system_reports (category, payload_json, created_at) "
                "VALUES (?, ?, ?)",
                (
                    category,
                    json.dumps(payload, ensure_ascii=True, default=str),
                    self._now(),
                ),
            )
            return int(cursor.lastrowid)

    def save_inventory(self, applications: list[dict[str, str]]) -> None:
        now = self._now()
        with self._connect() as connection:
            connection.execute("DELETE FROM application_inventory")
            connection.executemany(
                "INSERT INTO application_inventory "
                "(name, version, publisher, install_date, install_location, source, scanned_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        item.get("name", ""),
                        item.get("version", ""),
                        item.get("publisher", ""),
                        item.get("install_date", ""),
                        item.get("install_location", ""),
                        item.get("source", ""),
                        now,
                    )
                    for item in applications
                ],
            )

    def save_vulnerability_findings(
        self, findings: list[dict[str, str]]
    ) -> None:
        observed_at = self._now()
        with self._connect() as connection:
            connection.execute("DELETE FROM vulnerability_findings")
            connection.executemany(
                "INSERT INTO vulnerability_findings "
                "(title, severity, evidence, recommendation, observed_at) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        finding.get("title", ""),
                        finding.get("severity", "Not Available"),
                        finding.get("evidence", ""),
                        finding.get("recommendation", ""),
                        observed_at,
                    )
                    for finding in findings
                ],
            )

    def vulnerability_severity_counts(self) -> dict[str, int]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT severity, COUNT(*) AS count FROM vulnerability_findings "
                "GROUP BY severity"
            ).fetchall()
        return {str(row["severity"]): int(row["count"]) for row in rows}

    def record_performance(self, snapshot: dict[str, float | None]) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO performance_history "
                "(cpu_percent, memory_percent, disk_percent, "
                "upload_bytes_per_second, download_bytes_per_second, sampled_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    snapshot.get("cpu_percent"),
                    snapshot.get("memory_percent"),
                    snapshot.get("disk_percent"),
                    snapshot.get("upload_bytes_per_second"),
                    snapshot.get("download_bytes_per_second"),
                    self._now(),
                ),
            )
            return int(cursor.lastrowid)

    def record_notification(self, title: str, message: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO notifications (title, message, created_at) "
                "VALUES (?, ?, ?)",
                (title, message, self._now()),
            )
            return int(cursor.lastrowid)

    def clear_activity(self) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM scan_history")
            connection.execute("DELETE FROM security_events")
            connection.execute("DELETE FROM repair_history")

    def backup(self, destination: str | Path) -> Path:
        target = Path(destination).expanduser().resolve()
        if target == self.path.resolve():
            raise ValueError("Database backup destination must differ from the live database.")
        target.parent.mkdir(parents=True, exist_ok=True)
        with (
            sqlite3.connect(self.path, timeout=15) as source,
            sqlite3.connect(target, timeout=15) as backup,
        ):
            source.backup(backup)
        return target

    def get_preference(self, key: str, default: object = None) -> object:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value_json FROM user_preferences WHERE key = ?", (key,)
            ).fetchone()
        return default if row is None else json.loads(row["value_json"])

    def set_preference(self, key: str, value: object) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO user_preferences (key, value_json) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                (key, json.dumps(value, ensure_ascii=True)),
            )

    def record_repair(self, operation: str, status: str, details: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO repair_history (operation, status, details, created_at) "
                "VALUES (?, ?, ?, ?)",
                (operation, status, details, self._now()),
            )
            return int(cursor.lastrowid)

    def update_repair(self, repair_id: int, status: str, details: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE repair_history SET status = ?, details = ?, created_at = ? "
                "WHERE id = ?",
                (status, details, self._now(), repair_id),
            )

    def recent_repairs(self, limit: int = 50) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, operation, status, details, created_at "
                "FROM repair_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
