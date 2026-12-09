#!/usr/bin/env python3
"""SQLite store for Git Secrets Scanner results."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "secrets_scans.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               path TEXT, score INTEGER, grade TEXT, verdict TEXT,
               files_scanned INTEGER, findings_json TEXT,
               created_at TEXT DEFAULT (datetime('now')))"""
    )
    conn.commit()
    return conn


def save_scan(result, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO scans (path, score, grade, verdict, files_scanned, findings_json)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (result["path"], result["score"], result["grade"], result["verdict"],
         result["files_scanned"],
         json.dumps(result["findings"], ensure_ascii=False)))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_scans(limit=100, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, path, score, grade, verdict, files_scanned, created_at FROM scans"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    cols = ["id", "path", "score", "grade", "verdict", "files_scanned", "created_at"]
    return [dict(zip(cols, r)) for r in rows]


def get_scan(scan_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, path, score, grade, verdict, files_scanned, findings_json, created_at"
        " FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    findings = json.loads(row[6])
    return {"id": row[0], "path": row[1], "score": row[2], "grade": row[3],
            "verdict": row[4], "files_scanned": row[5], "findings": findings,
            "skipped": 0, "checked_at": row[7],
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low": sum(1 for f in findings if f["severity"] == "LOW")}


def stats(path=None):
    conn = get_db(path)
    total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    avg = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0]
    dirty = conn.execute("SELECT COUNT(*) FROM scans WHERE score < 90").fetchone()[0]
    conn.close()
    return {"total": total,
            "average_score": round(avg, 1) if avg is not None else None,
            "dirty": dirty}
