"""Deterministic synthetic security-log generation (seed 42).

Sources: auth, firewall, endpoint, dns, web. All users, hosts, IPs and
geolocations are invented. No real log data is used.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta

from .models import new_event

BASE = datetime(2026, 12, 7, 8, 0, 0)
USERS = ["j.smith", "a.patel", "m.lee", "s.garcia", "k.nguyen", "d.wilson"]
HOSTS = ["ws-101", "ws-102", "ws-103", "srv-db-01", "srv-web-01", "srv-file-01"]
INTERNAL_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15"]
EXTERNAL_IPS = ["93.184.216.34", "151.101.1.140", "104.16.132.229"]
ATTACK_IP = "203.0.113.45"   # known-bad IP, also the brute-force source
ATTACK_HOST = "ws-102"


def _ts(base, minutes):
    return (base + timedelta(minutes=minutes)).isoformat(timespec="seconds")


def _normal_auth(rng, start_min, count, user=None):
    events = []
    for i in range(count):
        events.append(new_event(
            ts=_ts(BASE, start_min + i * 7),
            source="auth", host=rng.choice(HOSTS),
            user=user or rng.choice(USERS),
            src_ip=rng.choice(INTERNAL_IPS),
            action="login", status="success", geo="Chicago, US",
            details="Successful interactive logon"))
    return events


def _normal_web(rng, start_min, count):
    events = []
    for i in range(count):
        events.append(new_event(
            ts=_ts(BASE, start_min + i * 5),
            source="web", host="srv-web-01",
            user=rng.choice(USERS), src_ip=rng.choice(INTERNAL_IPS),
            dst_ip="10.0.0.20", dst_port=443, action="GET /intranet",
            status="success", bytes_out=rng.randint(1_000, 50_000),
            details="HTTP 200 intranet request"))
    return events


def _normal_dns(rng, start_min, count):
    domains = ["intranet.corp.local", "mail.corp.local", "updates.vendor.com",
               "cdn.example.com"]
    events = []
    for i in range(count):
        events.append(new_event(
            ts=_ts(BASE, start_min + i * 4),
            source="dns", host=rng.choice(HOSTS),
            user=rng.choice(USERS), src_ip=rng.choice(INTERNAL_IPS),
            dst_ip="10.0.0.53", dst_port=53, action="query",
            status="success", details=f"DNS query {rng.choice(domains)}"))
    return events


def _normal_firewall(rng, start_min, count):
    events = []
    for i in range(count):
        events.append(new_event(
            ts=_ts(BASE, start_min + i * 6),
            source="firewall", host="fw-edge-01",
            src_ip=rng.choice(INTERNAL_IPS),
            dst_ip=rng.choice(EXTERNAL_IPS), dst_port=rng.choice([80, 443]),
            action="allow", status="success",
            bytes_out=rng.randint(5_000, 200_000),
            details="Outbound connection allowed"))
    return events


def _normal_endpoint(rng, start_min, count):
    procs = ["chrome.exe", "outlook.exe", "explorer.exe", "notepad.exe"]
    events = []
    for i in range(count):
        events.append(new_event(
            ts=_ts(BASE, start_min + i * 9),
            source="endpoint", host=rng.choice(HOSTS),
            user=rng.choice(USERS), action="process_start",
            status="success", process=rng.choice(procs),
            details="Process started"))
    return events


def generate_normal(seed=42):
    """A quiet business day: no alerts expected."""
    rng = random.Random(seed)
    events = []
    events += _normal_auth(rng, 0, 40)
    events += _normal_web(rng, 0, 40)
    events += _normal_dns(rng, 0, 40)
    events += _normal_firewall(rng, 0, 30)
    events += _normal_endpoint(rng, 0, 30)
    events.sort(key=lambda e: e["ts"])
    return events


def _attack_events():
    """Deterministic attack chain from ATTACK_IP / ATTACK_HOST."""
    ev = []
    # R02 brute force: 25 failed logins for j.smith in 10 minutes (also R01)
    for i in range(25):
        ev.append(new_event(
            ts=_ts(BASE, 120 + i), source="auth", host="srv-web-01",
            user="j.smith", src_ip=ATTACK_IP, action="login",
            status="failure", geo="Unknown",
            details="Failed password for j.smith"))
    # Successful login from the same IP right after (R03/R04 context)
    ev.append(new_event(
        ts=_ts(BASE, 150), source="auth", host="srv-web-01",
        user="j.smith", src_ip=ATTACK_IP, action="login",
        status="success", geo="Unknown",
        details="Successful logon after brute force"))
    # R04 odd-hour login (02:30)
    ev.append(new_event(
        ts="2026-12-07T02:30:00", source="auth", host="srv-web-01",
        user="a.patel", src_ip="198.51.100.23", action="login",
        status="success", geo="Unknown",
        details="Successful logon at 02:30"))
    # R05 impossible travel: Chicago 09:00, then Berlin 09:30
    ev.append(new_event(
        ts=_ts(BASE, 60), source="auth", host="srv-web-01",
        user="m.lee", src_ip="10.0.0.12", action="login",
        status="success", geo="Chicago, US",
        details="Successful logon"))
    ev.append(new_event(
        ts=_ts(BASE, 90), source="auth", host="srv-web-01",
        user="m.lee", src_ip="198.51.100.77", action="login",
        status="success", geo="Berlin, DE",
        details="Successful logon from new location"))
    # R07 port scan: 25 distinct ports from ATTACK_HOST within 5 minutes
    for i, port in enumerate(range(20, 45)):
        ev.append(new_event(
            ts=_ts(BASE, 180 + i // 5), source="firewall", host="fw-edge-01",
            src_ip="10.0.0.12", dst_ip="10.0.0.14",
            dst_port=port, action="deny", status="failure",
            details=f"Connection attempt to port {port} denied"))
    # R09 privilege escalation
    ev.append(new_event(
        ts=_ts(BASE, 200), source="endpoint", host=ATTACK_HOST,
        user="j.smith", action="sudo su", status="success",
        process="sudo", details="User j.smith escalated to root via sudo"))
    ev.append(new_event(
        ts=_ts(BASE, 201), source="endpoint", host=ATTACK_HOST,
        user="j.smith", action="usermod -aG admin", status="success",
        process="usermod", details="User added to admin group"))
    # R10 lateral movement: SMB to 5 internal hosts
    for i, dst in enumerate(["10.0.0.11", "10.0.0.13", "10.0.0.14", "10.0.0.15", "10.0.0.20"]):
        ev.append(new_event(
            ts=_ts(BASE, 210 + i), source="endpoint", host=ATTACK_HOST,
            user="j.smith", src_ip="10.0.0.12", dst_ip=dst,
            dst_port=445, action="smb_connect", status="success",
            details=f"SMB connection to {dst}"))
    # R06 beaconing: 12 connections every 5 min to the same external IP
    for i in range(12):
        ev.append(new_event(
            ts=_ts(BASE, 240 + i * 5), source="firewall", host="fw-edge-01",
            src_ip="10.0.0.12", dst_ip=ATTACK_IP, dst_port=443,
            action="allow", status="success", bytes_out=1_024,
            details="Outbound HTTPS to 203.0.113.45 (regular interval)"))
    # R08 DNS tunnelling: long labels
    for i in range(8):
        ev.append(new_event(
            ts=_ts(BASE, 300 + i), source="dns", host=ATTACK_HOST,
            user="j.smith", src_ip="10.0.0.12", dst_ip="10.0.0.53",
            dst_port=53, action="query", status="success",
            details="DNS query a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0.exfil.example.com"))
    # R11 exfiltration: 3 flows of 60 MB each
    for i in range(3):
        ev.append(new_event(
            ts=_ts(BASE, 330 + i * 2), source="firewall", host="fw-edge-01",
            src_ip="10.0.0.12", dst_ip=ATTACK_IP, dst_port=443,
            action="allow", status="success", bytes_out=60_000_000,
            details="Large outbound transfer to 203.0.113.45"))
    # R12 known-bad hash
    ev.append(new_event(
        ts=_ts(BASE, 360), source="endpoint", host=ATTACK_HOST,
        user="j.smith", action="process_start", status="success",
        process="malware.exe",
        file_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        details="Process started with known-bad hash"))
    # R03 known-bad IP traffic (already covered by brute force, add a web hit)
    ev.append(new_event(
        ts=_ts(BASE, 370), source="web", host="srv-web-01",
        user="j.smith", src_ip=ATTACK_IP, dst_ip="10.0.0.20",
        dst_port=443, action="GET /admin", status="failure",
        details="Request to /admin from known-bad IP"))
    ev.sort(key=lambda e: e["ts"])
    return ev


def generate_attack(seed=42):
    """Attack-only day: every rule should fire."""
    return _attack_events()


def generate_mixed(seed=42):
    """Normal traffic plus a reduced attack chain."""
    rng = random.Random(seed)
    events = generate_normal(seed)
    attack = _attack_events()
    # Keep the brute force, port scan and exfiltration; drop the rest.
    keep = [e for e in attack
            if e["details"].startswith("Failed password")
            or e["details"].startswith("Connection attempt to port")
            or e["details"].startswith("Large outbound transfer")]
    events = events + keep
    events.sort(key=lambda e: e["ts"])
    return events


DATASETS = {"normal": generate_normal, "attack": generate_attack, "mixed": generate_mixed}


def load_events(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def write_events(events, path):
    with open(path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return len(events)
