"""SQLite persistence for incidents, trusted IPs, and sensor deduplication."""
import json
import sqlite3
import threading

from contextlib import closing, contextmanager
from datetime import datetime, timezone

from fastapi import HTTPException


EVENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    payload TEXT NOT NULL
)
"""

WHITELIST_SCHEMA = """
CREATE TABLE IF NOT EXISTS trusted_ips (
    ip_address TEXT PRIMARY KEY,
    added_at TEXT NOT NULL
)
"""

SENSOR_SCHEMA = """
CREATE TABLE IF NOT EXISTS sensor_deliveries (
    event_id TEXT PRIMARY KEY
)
"""


class EventStore:
    def __init__(self, path_getter, logger):
        self._path_getter = path_getter
        self.logger = logger
        self._lock = threading.Lock()
        self._initialized = set()

    @contextmanager
    def connect(self):
        path = str(self._path_getter())
        with closing(sqlite3.connect(path, timeout=10)) as conn:
            conn.execute("PRAGMA busy_timeout=5000")
            if path not in self._initialized:
                with self._lock:
                    if path not in self._initialized:
                        conn.execute("PRAGMA journal_mode=WAL")
                        self._initialized.add(path)
            conn.execute(EVENT_SCHEMA)
            conn.execute(WHITELIST_SCHEMA)
            conn.execute(SENSOR_SCHEMA)
            yield conn

    def save_event(self, kind, ip, username, result):
        event = {
            "kind": kind,
            "ip_address": ip,
            "username": username,
            "decision": result.get("decision", result.get("action")),
            "status": result.get("status"),
            "risk_score": result.get("risk_score"),
            "detection_mode": result.get("detection_mode"),
            "cached": bool(result.get("cached", False)),
            "ueba_v2": result.get("ueba_v2"),
            "mfa_verified": result.get("mfa_verified"),
            "step_up_reasons": result.get("step_up_reasons"),
            "risk_factors": result.get("risk_factors"),
            "explanation": result.get("explanation"),
        }
        if kind == "Network" and result.get("shap") is not None:
            event["shap"] = result["shap"]
        try:
            with self.connect() as conn:
                conn.execute(
                    "INSERT INTO incidents(timestamp, payload) VALUES (?, ?)",
                    (datetime.now(timezone.utc).isoformat(), json.dumps(event)),
                )
                conn.commit()
            return True
        except sqlite3.Error:
            self.logger.exception("Event storage failed.")
            return False

    def get_events(self, limit):
        try:
            with self.connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, payload
                    FROM incidents
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [
                {"id": row[0], "timestamp": row[1], **json.loads(row[2])}
                for row in rows
            ]
        except sqlite3.Error:
            self.logger.exception("Event retrieval failed.")
            raise HTTPException(status_code=503, detail="Event storage unavailable.")

    def whitelist_lookup(self, ip):
        try:
            with self.connect() as conn:
                return conn.execute(
                    "SELECT 1 FROM trusted_ips WHERE ip_address=?",
                    (ip,),
                ).fetchone() is not None
        except sqlite3.Error:
            self.logger.exception("Whitelist lookup failed.")
            raise HTTPException(
                status_code=503,
                detail="Whitelist storage unavailable.",
            )

    def list_whitelist(self):
        try:
            with self.connect() as conn:
                rows = conn.execute(
                    "SELECT ip_address, added_at FROM trusted_ips ORDER BY ip_address"
                ).fetchall()
            return [
                {"ip_address": row[0], "added_at": row[1]}
                for row in rows
            ]
        except sqlite3.Error:
            self.logger.exception("Whitelist read failed.")
            raise HTTPException(
                status_code=503,
                detail="Whitelist storage unavailable.",
            )

    def add_whitelist(self, ip):
        try:
            with self.connect() as conn:
                changed = conn.execute(
                    "INSERT OR IGNORE INTO trusted_ips (ip_address, added_at) VALUES (?, ?)",
                    (ip, datetime.now(timezone.utc).isoformat()),
                ).rowcount
                conn.commit()
            return bool(changed)
        except sqlite3.Error:
            self.logger.exception("Whitelist write failed.")
            raise HTTPException(
                status_code=503,
                detail="Whitelist storage unavailable.",
            )

    def remove_whitelist(self, ip):
        try:
            with self.connect() as conn:
                changed = conn.execute(
                    "DELETE FROM trusted_ips WHERE ip_address=?",
                    (ip,),
                ).rowcount
                conn.commit()
            return bool(changed)
        except sqlite3.Error:
            self.logger.exception("Whitelist removal failed.")
            raise HTTPException(
                status_code=503,
                detail="Whitelist storage unavailable.",
            )

    def record_sensor(self, event_id, event):
        """Insert a sensor window once; return False for a duplicate delivery."""
        try:
            with self.connect() as conn:
                inserted = conn.execute(
                    "INSERT OR IGNORE INTO sensor_deliveries (event_id) VALUES (?)",
                    (event_id,),
                ).rowcount
                if not inserted:
                    return False
                conn.execute(
                    "INSERT INTO incidents(timestamp, payload) VALUES (?, ?)",
                    (datetime.now(timezone.utc).isoformat(), json.dumps(event)),
                )
                conn.commit()
            return True
        except sqlite3.Error:
            self.logger.exception("Sensor telemetry storage failed.")
            raise HTTPException(
                status_code=503,
                detail="Sensor storage unavailable.",
            )
