"""Data models for SOC Sentinel. All fields are plain dicts for SQLite storage."""
from __future__ import annotations

EVENT_SOURCES = ("auth", "firewall", "endpoint", "dns", "web")

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

ALERT_STATUSES = ("New", "Triaged", "Investigating", "Contained", "Resolved", "Closed")
DISPOSITIONS = ("True Positive", "False Positive", "Benign", "Escalate", "Undecided")

# Allowed status transitions for the investigation workflow.
ALLOWED_TRANSITIONS = {
    "New": {"Triaged", "Closed"},
    "Triaged": {"Investigating", "Closed"},
    "Investigating": {"Contained", "Resolved", "Closed"},
    "Contained": {"Resolved", "Closed"},
    "Resolved": {"Closed", "Investigating"},
    "Closed": set(),
}


def new_event(ts, source, host, user=None, src_ip=None, dst_ip=None,
              dst_port=None, action=None, status=None, geo=None,
              bytes_out=0, process=None, file_hash=None, details=""):
    return {
        "ts": ts, "source": source, "host": host, "user": user,
        "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
        "action": action, "status": status, "geo": geo,
        "bytes_out": bytes_out, "process": process, "file_hash": file_hash,
        "details": details,
    }


def new_alert(rule_id, title, severity, technique, src_ip=None, user=None,
              host=None, evidence="", count=1, first_seen=None, last_seen=None):
    return {
        "rule_id": rule_id, "title": title, "severity": severity,
        "technique": technique, "src_ip": src_ip, "user": user,
        "host": host, "evidence": evidence, "count": count,
        "first_seen": first_seen, "last_seen": last_seen,
        "status": "New", "disposition": "Undecided",
    }


def new_incident(title, severity, alert_ids, src_ip=None, user=None, host=None):
    return {
        "title": title, "severity": severity, "alert_ids": alert_ids,
        "src_ip": src_ip, "user": user, "host": host, "status": "New",
    }
