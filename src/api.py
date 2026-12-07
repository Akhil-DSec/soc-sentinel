"""FastAPI read-only API for SOC Sentinel."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI

from . import database
from .splunk_hec import SplunkHECClient

DB_PATH = Path(os.environ.get("SOC_DB", Path(__file__).resolve().parent.parent / "soc.db"))
app = FastAPI(title="SOC Sentinel API", version="1.0.0")
_hec = SplunkHECClient()


@app.get("/health")
def health():
    return {"status": "ok", "splunk": _hec.get_status()}


@app.get("/alerts")
def alerts(severity: str | None = None, status: str | None = None):
    conn = database.connect(DB_PATH)
    try:
        return database.fetch_alerts(conn, severity=severity, status=status)
    finally:
        conn.close()


@app.get("/incidents")
def incidents():
    conn = database.connect(DB_PATH)
    try:
        return database.fetch_incidents(conn)
    finally:
        conn.close()
