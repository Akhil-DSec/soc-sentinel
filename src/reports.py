"""Incident response reports and shift handoff generation."""
from __future__ import annotations

import json
from datetime import datetime


def incident_report_markdown(incident, alerts):
    lines = [
        f"# Incident Response Report — Incident {incident.get('id', '?')}",
        "",
        f"**Title:** {incident['title']}",
        f"**Severity:** {incident['severity']}",
        f"**Status:** {incident.get('status', 'New')}",
        f"**Source IP:** {incident.get('src_ip') or 'n/a'}",
        f"**User:** {incident.get('user') or 'n/a'}",
        f"**Host:** {incident.get('host') or 'n/a'}",
        "",
        "## Alerts in this incident",
        "",
    ]
    for a in alerts:
        lines += [
            f"- **[{a['severity']}] {a['title']}** ({a['rule_id']}, {a['technique']})",
            f"  - Status: {a['status']}, Disposition: {a['disposition']}",
            f"  - Evidence: {a['evidence']}",
            f"  - Window: {a['first_seen']} → {a['last_seen']}",
        ]
    lines += ["", "## Response notes", "",
              "1. Triage: confirm the alert is not a false positive (check the evidence).",
              "2. Contain: isolate the host / block the source IP at the firewall.",
              "3. Eradicate: remove malicious processes, reset compromised credentials.",
              "4. Recover: restore service, verify clean state, monitor for recurrence.",
              "5. Lessons learned: record what worked and what to improve.",
              "",
              "_Synthetic lab data — this is a demonstration report, not a real incident._"]
    return "\n".join(lines)


def incident_report_json(incident, alerts):
    return json.dumps({"incident": incident, "alerts": alerts}, indent=2, default=str)


def shift_handoff(alerts, incidents):
    open_alerts = [a for a in alerts if a["status"] not in ("Resolved", "Closed")]
    lines = [
        f"# SOC Shift Handoff — {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "",
        f"Open alerts: {len(open_alerts)} | Open incidents: "
        f"{len([i for i in incidents if i.get('status') != 'Closed'])}",
        "",
        "## Open alerts",
    ]
    for a in open_alerts:
        lines.append(f"- [{a['severity']}] {a['title']} — {a['status']} "
                     f"({a['rule_id']}, {a.get('src_ip') or 'no IP'})")
    lines += ["", "## Open incidents"]
    for i in incidents:
        if i.get("status") != "Closed":
            lines.append(f"- [{i['severity']}] {i['title']} — {i.get('status')}")
    lines += ["", "## Watch items",
              "- Monitor the brute-force source IP for new attempts.",
              "- Re-check odd-hour logins against the on-call roster.",
              "", "_Synthetic lab data._"]
    return "\n".join(lines)
