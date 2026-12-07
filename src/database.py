"""SQLite persistence for SOC Sentinel."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, source TEXT NOT NULL, host TEXT,
    user TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER,
    action TEXT, status TEXT, geo TEXT, bytes_out INTEGER DEFAULT 0,
    process TEXT, file_hash TEXT, details TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    technique TEXT, src_ip TEXT, user TEXT, host TEXT, evidence TEXT,
    count INTEGER DEFAULT 1, first_seen TEXT, last_seen TEXT,
    status TEXT DEFAULT 'New', disposition TEXT DEFAULT 'Undecided',
    notes TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL, severity TEXT NOT NULL, alert_ids TEXT NOT NULL,
    src_ip TEXT, user TEXT, host TEXT, status TEXT DEFAULT 'New',
    created TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
"""


def connect(db_path):
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path):
    conn = connect(db_path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def insert_events(conn, events):
    rows = [(e["ts"], e["source"], e.get("host"), e.get("user"), e.get("src_ip"),
             e.get("dst_ip"), e.get("dst_port"), e.get("action"), e.get("status"),
             e.get("geo"), e.get("bytes_out", 0), e.get("process"),
             e.get("file_hash"), e.get("details", "")) for e in events]
    conn.executemany(
        "INSERT INTO events (ts, source, host, user, src_ip, dst_ip, dst_port,"
        " action, status, geo, bytes_out, process, file_hash, details)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return len(rows)


def insert_alerts(conn, alerts):
    rows = [(a["rule_id"], a["title"], a["severity"], a["technique"],
             a.get("src_ip"), a.get("user"), a.get("host"), a.get("evidence", ""),
             a.get("count", 1), a.get("first_seen"), a.get("last_seen"),
             a.get("status", "New"), a.get("disposition", "Undecided"))
            for a in alerts]
    conn.executemany(
        "INSERT INTO alerts (rule_id, title, severity, technique, src_ip, user,"
        " host, evidence, count, first_seen, last_seen, status, disposition)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return len(rows)


def insert_incidents(conn, incidents):
    rows = [(i["title"], i["severity"], json.dumps(i["alert_ids"]),
             i.get("src_ip"), i.get("user"), i.get("host"),
             i.get("status", "New")) for i in incidents]
    conn.executemany(
        "INSERT INTO incidents (title, severity, alert_ids, src_ip, user, host, status)"
        " VALUES (?,?,?,?,?,?,?)", rows)
    conn.commit()
    return len(rows)


def fetch_events(conn, limit=10000):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM events ORDER BY ts LIMIT ?", (limit,))]


def fetch_alerts(conn, status=None, severity=None, rule_id=None):
    q = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if status:
        q += " AND status = ?"; params.append(status)
    if severity:
        q += " AND severity = ?"; params.append(severity)
    if rule_id:
        q += " AND rule_id = ?"; params.append(rule_id)
    q += " ORDER BY first_seen"
    return [dict(r) for r in conn.execute(q, params)]


def fetch_incidents(conn):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM incidents ORDER BY id")]


def update_alert(conn, alert_id, status=None, disposition=None, notes=None):
    fields, params = [], []
    if status is not None:
        fields.append("status = ?"); params.append(status)
    if disposition is not None:
        fields.append("disposition = ?"); params.append(disposition)
    if notes is not None:
        fields.append("notes = ?"); params.append(notes)
    if not fields:
        return False
    params.append(alert_id)
    cur = conn.execute(
        f"UPDATE alerts SET {', '.join(fields)} WHERE id = ?", params)
    conn.commit()
    return cur.rowcount == 1


def counts(conn):
    return {
        "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "alerts": conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
        "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
    }
