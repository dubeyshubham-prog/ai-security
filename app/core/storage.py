import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class PlatformStorage:
    """Thread-safe SQLite persistence for Discovery, Protection, and Scan Reports."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS protection_scans (
                    scan_id TEXT PRIMARY KEY,
                    name TEXT,
                    pack TEXT,
                    status TEXT,
                    grade TEXT,
                    risk_score INTEGER,
                    counts_json TEXT,
                    started_at TEXT,
                    payload_json TEXT,
                    report_html TEXT
                );
                CREATE TABLE IF NOT EXISTS inventory_scans (
                    scan_id TEXT PRIMARY KEY,
                    project_path TEXT,
                    status TEXT,
                    scanned_at TEXT,
                    payload_json TEXT
                );
                CREATE TABLE IF NOT EXISTS inventory_baselines (
                    norm_path TEXT PRIMARY KEY,
                    asset_ids_json TEXT,
                    updated_at TEXT
                );
                """
            )

    # ---- Protection Scans ----

    def save_protection_scan(
        self, scan_id: str, data: Dict[str, Any], report_html: Optional[str] = None
    ) -> None:
        with self._lock, self._connect() as conn:
            existing_html = None
            if report_html is None:
                row = conn.execute(
                    "SELECT report_html FROM protection_scans WHERE scan_id = ?", (scan_id,)
                ).fetchone()
                if row:
                    existing_html = row["report_html"]

            conn.execute(
                """
                INSERT INTO protection_scans (
                    scan_id, name, pack, status, grade, risk_score,
                    counts_json, started_at, payload_json, report_html
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    name = excluded.name,
                    pack = excluded.pack,
                    status = excluded.status,
                    grade = excluded.grade,
                    risk_score = excluded.risk_score,
                    counts_json = excluded.counts_json,
                    started_at = excluded.started_at,
                    payload_json = excluded.payload_json,
                    report_html = COALESCE(excluded.report_html, protection_scans.report_html)
                """,
                (
                    scan_id,
                    data.get("name"),
                    data.get("pack"),
                    data.get("status"),
                    data.get("grade"),
                    data.get("risk_score"),
                    json.dumps(data.get("counts")) if data.get("counts") is not None else None,
                    data.get("started_at"),
                    json.dumps(data, ensure_ascii=False),
                    report_html if report_html is not None else existing_html,
                ),
            )

    def get_protection_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM protection_scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if not row or not row["payload_json"]:
            return None
        return json.loads(row["payload_json"])

    def get_protection_report_html(self, scan_id: str) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT report_html FROM protection_scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        return row["report_html"] if row and row["report_html"] else None

    def list_protection_scans(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, name, pack, status, grade, risk_score, counts_json, started_at
                FROM protection_scans
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "scan_id": r["scan_id"],
                    "name": r["name"],
                    "pack": r["pack"],
                    "status": r["status"],
                    "grade": r["grade"],
                    "risk_score": r["risk_score"],
                    "counts": json.loads(r["counts_json"]) if r["counts_json"] else None,
                    "started_at": r["started_at"],
                }
            )
        return out

    # ---- Discovery (Inventory) Scans & Baselines ----

    def save_inventory_scan(self, scan_id: str, data: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO inventory_scans (scan_id, project_path, status, scanned_at, payload_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    project_path = excluded.project_path,
                    status = excluded.status,
                    scanned_at = excluded.scanned_at,
                    payload_json = excluded.payload_json
                """,
                (
                    scan_id,
                    data.get("project_path"),
                    data.get("status"),
                    data.get("scanned_at"),
                    json.dumps(data, ensure_ascii=False),
                ),
            )

    def get_inventory_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM inventory_scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if not row or not row["payload_json"]:
            return None
        return json.loads(row["payload_json"])

    def list_inventory_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, project_path, status, scanned_at, payload_json
                FROM inventory_scans
                ORDER BY scanned_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results = []
        for r in rows:
            payload = json.loads(r["payload_json"]) if r["payload_json"] else {}
            results.append(
                {
                    "scan_id": r["scan_id"],
                    "project_path": r["project_path"],
                    "status": r["status"],
                    "scanned_at": r["scanned_at"],
                    "summary": payload.get("summary", {}),
                }
            )
        return results

    def get_baseline(self, norm_path: str) -> Optional[Set[str]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT asset_ids_json FROM inventory_baselines WHERE norm_path = ?",
                (norm_path,),
            ).fetchone()
        if not row or not row["asset_ids_json"]:
            return None
        return set(json.loads(row["asset_ids_json"]))

    def save_baseline(self, norm_path: str, asset_ids: Set[str], updated_at: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO inventory_baselines (norm_path, asset_ids_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(norm_path) DO UPDATE SET
                    asset_ids_json = excluded.asset_ids_json,
                    updated_at = excluded.updated_at
                """,
                (norm_path, json.dumps(sorted(asset_ids)), updated_at),
            )
