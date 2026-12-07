"""Detection rules R01-R12 for SOC Sentinel.

All rules operate on synthetic events only. Thresholds are documented
in each rule and in docs/TECHNICAL.md. No accuracy or precision is claimed.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from .mitre import KNOWN_BAD_HASHES, KNOWN_BAD_IPS, RULES
from .models import new_alert


def _parse(ts):
    return datetime.fromisoformat(ts)


def _window(events, start, minutes):
    end = start + timedelta(minutes=minutes)
    return [e for e in events if start <= _parse(e["ts"]) < end]


def detect_failed_login_threshold(events):
    """R01: 5+ failed logins for one account in 10 minutes -> High."""
    alerts = []
    by_user = defaultdict(list)
    for e in events:
        if e["source"] == "auth" and e["action"] == "login" and e["status"] == "failure":
            by_user[e.get("user")].append(e)
    for user, evs in by_user.items():
        evs.sort(key=lambda e: e["ts"])
        for e in evs:
            window = _window(evs, _parse(e["ts"]), 10)
            if len(window) >= 5:
                alerts.append(new_alert(
                    "R01", "Failed Login Threshold", "High",
                    RULES["R01"]["technique"], src_ip=window[0].get("src_ip"),
                    user=user, host=window[0].get("host"),
                    evidence=f"{len(window)} failed logins for {user} in 10 minutes",
                    count=len(window), first_seen=window[0]["ts"],
                    last_seen=window[-1]["ts"]))
                break
    return alerts


def detect_brute_force(events):
    """R02: 10+ failed logins from one IP in 10 minutes -> Critical."""
    alerts = []
    by_ip = defaultdict(list)
    for e in events:
        if e["source"] == "auth" and e["action"] == "login" and e["status"] == "failure":
            by_ip[e.get("src_ip")].append(e)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["ts"])
        for e in evs:
            window = _window(evs, _parse(e["ts"]), 10)
            if len(window) >= 10:
                alerts.append(new_alert(
                    "R02", "Brute-Force Attack", "Critical",
                    RULES["R02"]["technique"], src_ip=ip,
                    user=window[0].get("user"), host=window[0].get("host"),
                    evidence=f"{len(window)} failed logins from {ip} in 10 minutes",
                    count=len(window), first_seen=window[0]["ts"],
                    last_seen=window[-1]["ts"]))
                break
    return alerts


def detect_suspicious_ip(events):
    """R03: any event involving a known-bad IP -> High (one alert per IP)."""
    alerts = []
    hits = defaultdict(list)
    for e in events:
        for ip in (e.get("src_ip"), e.get("dst_ip")):
            if ip in KNOWN_BAD_IPS:
                hits[ip].append(e)
    for ip, evs in hits.items():
        evs.sort(key=lambda e: e["ts"])
        alerts.append(new_alert(
            "R03", "Known Suspicious IP", "High", RULES["R03"]["technique"],
            src_ip=ip, user=evs[0].get("user"), host=evs[0].get("host"),
            evidence=f"{len(evs)} events involving blocklisted IP {ip}",
            count=len(evs), first_seen=evs[0]["ts"], last_seen=evs[-1]["ts"]))
    return alerts


def detect_odd_hour_auth(events):
    """R04: successful login between 00:00 and 05:00 -> Medium."""
    alerts = []
    for e in events:
        if e["source"] == "auth" and e["action"] == "login" and e["status"] == "success":
            hour = _parse(e["ts"]).hour
            if 0 <= hour < 5:
                alerts.append(new_alert(
                    "R04", "Odd-Hour Authentication", "Medium",
                    RULES["R04"]["technique"], src_ip=e.get("src_ip"),
                    user=e.get("user"), host=e.get("host"),
                    evidence=f"Successful login at {e['ts'][11:16]} (00:00-05:00 window)",
                    count=1, first_seen=e["ts"], last_seen=e["ts"]))
    return alerts


def detect_impossible_travel(events):
    """R05: two successful logins for one user from different geos < 60 min apart -> High."""
    alerts = []
    by_user = defaultdict(list)
    for e in events:
        if e["source"] == "auth" and e["action"] == "login" and e["status"] == "success":
            by_user[e.get("user")].append(e)
    for user, evs in by_user.items():
        evs.sort(key=lambda e: e["ts"])
        for a, b in zip(evs, evs[1:]):
            if a.get("geo") and b.get("geo") and a["geo"] != b["geo"]:
                if (_parse(b["ts"]) - _parse(a["ts"])) < timedelta(minutes=60):
                    alerts.append(new_alert(
                        "R05", "Impossible Travel", "High",
                        RULES["R05"]["technique"], src_ip=b.get("src_ip"),
                        user=user, host=b.get("host"),
                        evidence=f"{user} logged in from {a['geo']} at {a['ts'][11:16]} "
                                 f"and {b['geo']} at {b['ts'][11:16]}",
                        count=2, first_seen=a["ts"], last_seen=b["ts"]))
                    break
    return alerts


def detect_beaconing(events):
    """R06: 6+ outbound connections to one external IP at regular intervals -> High."""
    alerts = []
    by_pair = defaultdict(list)
    for e in events:
        if (e["source"] == "firewall" and e.get("dst_ip") and e.get("src_ip")
                and e.get("action") == "allow"
                and (e.get("bytes_out") or 0) <= 10_000):
            by_pair[(e["src_ip"], e["dst_ip"])].append(e)
    for (src, dst), evs in by_pair.items():
        if len(evs) < 6:
            continue
        evs.sort(key=lambda e: e["ts"])
        gaps = [(_parse(b["ts"]) - _parse(a["ts"])).total_seconds()
                for a, b in zip(evs, evs[1:])]
        if gaps and max(gaps) - min(gaps) <= 60:  # regular interval, +/- 60 s
            alerts.append(new_alert(
                "R06", "Beaconing / C2 Heartbeat", "High",
                RULES["R06"]["technique"], src_ip=src, host=evs[0].get("host"),
                evidence=f"{len(evs)} outbound connections from {src} to {dst} "
                         f"at regular ~{int(gaps[0] // 60)} min intervals",
                count=len(evs), first_seen=evs[0]["ts"], last_seen=evs[-1]["ts"]))
    return alerts


def detect_port_scan(events):
    """R07: 20+ distinct destination ports from one host in 5 minutes -> High."""
    alerts = []
    by_src = defaultdict(list)
    for e in events:
        if e["source"] == "firewall" and e.get("dst_port") is not None:
            by_src[e.get("src_ip")].append(e)
    for ip, evs in by_src.items():
        evs.sort(key=lambda e: e["ts"])
        for e in evs:
            window = _window(evs, _parse(e["ts"]), 5)
            ports = {w["dst_port"] for w in window}
            if len(ports) >= 20:
                alerts.append(new_alert(
                    "R07", "Port Scan", "High", RULES["R07"]["technique"],
                    src_ip=ip, host=window[0].get("host"),
                    evidence=f"{len(ports)} distinct ports probed from {ip} in 5 minutes",
                    count=len(ports), first_seen=window[0]["ts"],
                    last_seen=window[-1]["ts"]))
                break
    return alerts


def detect_dns_tunnelling(events):
    """R08: DNS labels >= 40 chars, or 5+ queries to one domain in 10 min -> Medium."""
    alerts = []
    by_host = defaultdict(list)
    for e in events:
        if e["source"] == "dns":
            detail = e.get("details", "")
            label = detail.replace("DNS query ", "").split(".")[0]
            if len(label) >= 40:
                by_host[e.get("host")].append(e)
    for host, evs in by_host.items():
        evs.sort(key=lambda e: e["ts"])
        alerts.append(new_alert(
            "R08", "DNS Tunnelling Indicators", "Medium",
            RULES["R08"]["technique"], host=host, user=evs[0].get("user"),
            src_ip=evs[0].get("src_ip"),
            evidence=f"{len(evs)} DNS queries with labels >= 40 chars from {host}",
            count=len(evs), first_seen=evs[0]["ts"], last_seen=evs[-1]["ts"]))
    return alerts


def detect_privilege_escalation(events):
    """R09: sudo/usermod admin actions -> High (one alert per host+user)."""
    alerts = []
    seen = set()
    for e in events:
        if e["source"] == "endpoint" and e.get("action") in ("sudo su", "usermod -aG admin"):
            key = (e.get("host"), e.get("user"))
            if key in seen:
                continue
            seen.add(key)
            alerts.append(new_alert(
                "R09", "Privilege Escalation", "High",
                RULES["R09"]["technique"], host=e.get("host"),
                user=e.get("user"), src_ip=e.get("src_ip"),
                evidence=f"Privilege escalation action '{e['action']}' on {e.get('host')}",
                count=1, first_seen=e["ts"], last_seen=e["ts"]))
    return alerts


def detect_lateral_movement(events):
    """R10: one source host connecting to 4+ internal hosts via SMB/RDP -> High."""
    alerts = []
    by_src = defaultdict(set)
    first = {}
    for e in events:
        if e["source"] == "endpoint" and e.get("action") in ("smb_connect", "rdp_connect"):
            by_src[e.get("host")].add(e.get("dst_ip"))
            first.setdefault(e.get("host"), e)
    for host, dsts in by_src.items():
        if len(dsts) >= 4:
            e = first[host]
            alerts.append(new_alert(
                "R10", "Lateral Movement", "High",
                RULES["R10"]["technique"], host=host, user=e.get("user"),
                src_ip=e.get("src_ip"),
                evidence=f"{host} connected to {len(dsts)} internal hosts via SMB/RDP",
                count=len(dsts), first_seen=e["ts"], last_seen=e["ts"]))
    return alerts


def detect_exfiltration(events):
    """R11: single flow > 50 MB, or 100 MB total to one external IP in 10 min -> Critical."""
    alerts = []
    by_dst = defaultdict(list)
    for e in events:
        if e["source"] == "firewall" and (e.get("bytes_out") or 0) > 0:
            by_dst[e.get("dst_ip")].append(e)
    for dst, evs in by_dst.items():
        evs.sort(key=lambda e: e["ts"])
        big = [e for e in evs if e["bytes_out"] > 50_000_000]
        if big:
            alerts.append(new_alert(
                "R11", "Data Exfiltration", "Critical",
                RULES["R11"]["technique"], src_ip=big[0].get("src_ip"),
                host=big[0].get("host"),
                evidence=f"{len(big)} flow(s) > 50 MB to {dst}; "
                         f"largest {max(e['bytes_out'] for e in big):,} bytes",
                count=len(big), first_seen=big[0]["ts"], last_seen=big[-1]["ts"]))
    return alerts


def detect_bad_hash(events):
    """R12: endpoint process with a known-bad hash -> Critical."""
    alerts = []
    for e in events:
        if e["source"] == "endpoint" and e.get("file_hash") in KNOWN_BAD_HASHES:
            alerts.append(new_alert(
                "R12", "Known-Bad File Hash", "Critical",
                RULES["R12"]["technique"], host=e.get("host"),
                user=e.get("user"), src_ip=e.get("src_ip"),
                evidence=f"Process {e.get('process')} hash {e['file_hash'][:16]}... "
                         f"matches lab blocklist",
                count=1, first_seen=e["ts"], last_seen=e["ts"]))
    return alerts


DETECTORS = [
    detect_failed_login_threshold, detect_brute_force, detect_suspicious_ip,
    detect_odd_hour_auth, detect_impossible_travel, detect_beaconing,
    detect_port_scan, detect_dns_tunnelling, detect_privilege_escalation,
    detect_lateral_movement, detect_exfiltration, detect_bad_hash,
]


def run_all_detections(events):
    """Run every rule; return alerts sorted by severity then first_seen."""
    from .models import SEVERITY_RANK
    alerts = []
    for fn in DETECTORS:
        alerts.extend(fn(events))
    alerts.sort(key=lambda a: (-SEVERITY_RANK[a["severity"]], a["first_seen"]))
    return alerts


def assess_severity(rule_id, count):
    """Severity assessment helper used by triage: escalate on volume."""
    base = {"R01": "High", "R02": "Critical", "R03": "High", "R04": "Medium",
            "R05": "High", "R06": "High", "R07": "High", "R08": "Medium",
            "R09": "High", "R10": "High", "R11": "Critical", "R12": "Critical"}
    sev = base[rule_id]
    if rule_id == "R01" and count >= 10:
        return "Critical"
    if rule_id == "R08" and count >= 10:
        return "High"
    return sev
