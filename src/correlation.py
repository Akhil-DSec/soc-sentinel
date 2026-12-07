"""Cross-source event correlation: group related alerts into incidents."""
from __future__ import annotations

from datetime import datetime, timedelta

from .models import SEVERITY_RANK, new_incident


def correlate_alerts(alerts, window_minutes=60):
    """Group alerts sharing a src_ip, user, or host within the window.

    Returns a list of incident dicts. Alerts with no shared key become
    single-alert incidents only if they are High or Critical; Low/Medium
    alerts with no related alerts stay ungrouped (no incident created).
    """
    if not alerts:
        return []
    ordered = sorted(alerts, key=lambda a: a["first_seen"] or "")
    for pos, alert in enumerate(ordered):
        alert.setdefault("_idx", pos)
    groups = []  # list of (key, [alerts])

    def key_of(a):
        return a.get("src_ip") or a.get("user") or a.get("host") or "unknown"

    for alert in ordered:
        placed = False
        for key, members in groups:
            last = members[-1]
            t0 = datetime.fromisoformat(last["first_seen"] or last["last_seen"])
            t1 = datetime.fromisoformat(alert["first_seen"] or alert["last_seen"])
            same_key = (key == key_of(alert)
                        or (alert.get("src_ip") and alert["src_ip"] == last.get("src_ip"))
                        or (alert.get("user") and alert["user"] == last.get("user")))
            if same_key and abs((t1 - t0).total_seconds()) <= window_minutes * 60:
                members.append(alert)
                placed = True
                break
        if not placed:
            groups.append((key_of(alert), [alert]))

    incidents = []
    for key, members in groups:
        if len(members) == 1 and members[0]["severity"] in ("Low", "Medium"):
            continue
        top = max(members, key=lambda a: SEVERITY_RANK[a["severity"]])
        first = members[0]
        title = (f"Correlated incident: {top['title']} "
                 f"({len(members)} alert{'s' if len(members) != 1 else ''})")
        incidents.append(new_incident(
            title, top["severity"],
            [m.get("id") if m.get("id") is not None else m.get("_idx")
             for m in members],
            src_ip=first.get("src_ip"), user=first.get("user"),
            host=first.get("host")))
    return incidents
