"""Tests for detection rules R01-R12 (trigger, non-trigger, boundary)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import detection as d  # noqa: E402
from src.ingest import generate_attack, generate_mixed, generate_normal  # noqa: E402
from src.models import new_event  # noqa: E402

BASE = "2026-12-07T08:00:00"


def _auth_failures(n, user="u1", ip="10.0.0.9", start_min=0):
    return [new_event(f"2026-12-07T08:{start_min + i:02d}:00", "auth", "srv-web-01",
                      user=user, src_ip=ip, action="login", status="failure")
            for i in range(n)]


def test_r01_fires_at_five_failures():
    assert len(d.detect_failed_login_threshold(_auth_failures(5))) == 1


def test_r01_no_fire_below_threshold():
    assert d.detect_failed_login_threshold(_auth_failures(4)) == []


def test_r01_one_alert_per_user():
    evs = _auth_failures(6, user="u1") + _auth_failures(6, user="u2", ip="10.0.0.10")
    assert len(d.detect_failed_login_threshold(evs)) == 2


def test_r02_fires_at_ten_failures():
    alerts = d.detect_brute_force(_auth_failures(10))
    assert len(alerts) == 1 and alerts[0]["severity"] == "Critical"


def test_r02_no_fire_at_nine():
    assert d.detect_brute_force(_auth_failures(9)) == []


def test_r02_scoped_per_ip():
    evs = _auth_failures(6, ip="10.0.0.9") + _auth_failures(6, ip="10.0.0.10")
    assert d.detect_brute_force(evs) == []


def test_r03_fires_on_known_bad_ip():
    ev = [new_event(BASE, "web", "srv-web-01", src_ip="203.0.113.45",
                    action="GET /", status="success")]
    alerts = d.detect_suspicious_ip(ev)
    assert len(alerts) == 1 and alerts[0]["severity"] == "High"


def test_r03_no_fire_on_clean_ip():
    ev = [new_event(BASE, "web", "srv-web-01", src_ip="10.0.0.11",
                    action="GET /", status="success")]
    assert d.detect_suspicious_ip(ev) == []


def test_r04_fires_at_0230():
    ev = [new_event("2026-12-07T02:30:00", "auth", "srv-web-01", user="u1",
                    src_ip="10.0.0.11", action="login", status="success")]
    assert len(d.detect_odd_hour_auth(ev)) == 1


def test_r04_no_fire_at_0800():
    ev = [new_event(BASE, "auth", "srv-web-01", user="u1",
                    src_ip="10.0.0.11", action="login", status="success")]
    assert d.detect_odd_hour_auth(ev) == []


def test_r04_boundary_0500_no_fire():
    ev = [new_event("2026-12-07T05:00:00", "auth", "srv-web-01", user="u1",
                    src_ip="10.0.0.11", action="login", status="success")]
    assert d.detect_odd_hour_auth(ev) == []


def test_r05_fires_on_impossible_travel():
    evs = [
        new_event("2026-12-07T09:00:00", "auth", "srv-web-01", user="u1",
                  src_ip="10.0.0.11", action="login", status="success", geo="Chicago, US"),
        new_event("2026-12-07T09:30:00", "auth", "srv-web-01", user="u1",
                  src_ip="198.51.100.77", action="login", status="success", geo="Berlin, DE"),
    ]
    assert len(d.detect_impossible_travel(evs)) == 1


def test_r05_no_fire_same_geo():
    evs = [
        new_event("2026-12-07T09:00:00", "auth", "srv-web-01", user="u1",
                  src_ip="10.0.0.11", action="login", status="success", geo="Chicago, US"),
        new_event("2026-12-07T09:30:00", "auth", "srv-web-01", user="u1",
                  src_ip="10.0.0.12", action="login", status="success", geo="Chicago, US"),
    ]
    assert d.detect_impossible_travel(evs) == []


def test_r06_fires_on_regular_beacon():
    evs = [new_event(f"2026-12-07T08:{i * 5:02d}:00", "firewall", "fw-edge-01",
                     src_ip="10.0.0.12", dst_ip="203.0.113.45", dst_port=443,
                     action="allow", status="success") for i in range(6)]
    assert len(d.detect_beaconing(evs)) == 1


def test_r06_no_fire_on_irregular():
    evs = [new_event(t, "firewall", "fw-edge-01", src_ip="10.0.0.12",
                     dst_ip="203.0.113.45", dst_port=443, action="allow",
                     status="success")
           for t in ["2026-12-07T08:00:00", "2026-12-07T08:03:00",
                     "2026-12-07T08:20:00", "2026-12-07T08:21:00",
                     "2026-12-07T08:55:00", "2026-12-07T09:40:00"]]
    assert d.detect_beaconing(evs) == []


def test_r07_fires_at_20_ports():
    evs = [new_event(f"2026-12-07T08:00:{i * 3:02d}", "firewall", "fw-edge-01",
                     src_ip="10.0.0.12", dst_ip="10.0.0.14", dst_port=1000 + i,
                     action="deny", status="failure") for i in range(20)]
    assert len(d.detect_port_scan(evs)) == 1


def test_r07_no_fire_at_19_ports():
    evs = [new_event(f"2026-12-07T08:00:{i * 3:02d}", "firewall", "fw-edge-01",
                     src_ip="10.0.0.12", dst_ip="10.0.0.14", dst_port=1000 + i,
                     action="deny", status="failure") for i in range(19)]
    assert d.detect_port_scan(evs) == []


def test_r08_fires_on_long_dns_label():
    ev = [new_event(BASE, "dns", "ws-102", user="u1", src_ip="10.0.0.12",
                    dst_ip="10.0.0.53", dst_port=53, action="query",
                    status="success",
                    details="DNS query " + "a" * 45 + ".exfil.example.com")]
    assert len(d.detect_dns_tunnelling(ev)) == 1


def test_r08_no_fire_on_short_label():
    ev = [new_event(BASE, "dns", "ws-102", user="u1", src_ip="10.0.0.12",
                    dst_ip="10.0.0.53", dst_port=53, action="query",
                    status="success", details="DNS query mail.corp.local")]
    assert d.detect_dns_tunnelling(ev) == []


def test_r09_fires_on_sudo():
    ev = [new_event(BASE, "endpoint", "ws-102", user="u1", action="sudo su",
                    status="success", process="sudo")]
    assert len(d.detect_privilege_escalation(ev)) == 1


def test_r09_no_fire_on_normal_process():
    ev = [new_event(BASE, "endpoint", "ws-102", user="u1",
                    action="process_start", status="success", process="chrome.exe")]
    assert d.detect_privilege_escalation(ev) == []


def test_r10_fires_at_four_hosts():
    evs = [new_event(f"2026-12-07T08:0{i}:00", "endpoint", "ws-102", user="u1",
                     src_ip="10.0.0.12", dst_ip=f"10.0.0.1{i}", dst_port=445,
                     action="smb_connect", status="success") for i in range(4)]
    assert len(d.detect_lateral_movement(evs)) == 1


def test_r10_no_fire_at_three_hosts():
    evs = [new_event(f"2026-12-07T08:0{i}:00", "endpoint", "ws-102", user="u1",
                     src_ip="10.0.0.12", dst_ip=f"10.0.0.1{i}", dst_port=445,
                     action="smb_connect", status="success") for i in range(3)]
    assert d.detect_lateral_movement(evs) == []


def test_r11_fires_on_large_flow():
    ev = [new_event(BASE, "firewall", "fw-edge-01", src_ip="10.0.0.12",
                    dst_ip="203.0.113.45", dst_port=443, action="allow",
                    status="success", bytes_out=60_000_000)]
    alerts = d.detect_exfiltration(ev)
    assert len(alerts) == 1 and alerts[0]["severity"] == "Critical"


def test_r11_no_fire_on_small_flow():
    ev = [new_event(BASE, "firewall", "fw-edge-01", src_ip="10.0.0.12",
                    dst_ip="203.0.113.45", dst_port=443, action="allow",
                    status="success", bytes_out=100_000)]
    assert d.detect_exfiltration(ev) == []


def test_r12_fires_on_known_bad_hash():
    ev = [new_event(BASE, "endpoint", "ws-102", user="u1",
                    action="process_start", status="success", process="malware.exe",
                    file_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    assert len(d.detect_bad_hash(ev)) == 1


def test_r12_no_fire_on_unknown_hash():
    ev = [new_event(BASE, "endpoint", "ws-102", user="u1",
                    action="process_start", status="success", process="chrome.exe",
                    file_hash="aaaa" * 16)]
    assert d.detect_bad_hash(ev) == []


def test_normal_dataset_zero_alerts():
    assert d.run_all_detections(generate_normal()) == []


def test_attack_dataset_fires_all_rules():
    alerts = d.run_all_detections(generate_attack())
    fired = {a["rule_id"] for a in alerts}
    assert fired == {f"R{i:02d}" for i in range(1, 13)}, fired


def test_mixed_dataset_alert_counts():
    alerts = d.run_all_detections(generate_mixed())
    fired = {a["rule_id"] for a in alerts}
    assert fired == {"R01", "R02", "R03", "R07", "R11"}, fired


def test_assess_severity_escalates_r01():
    assert d.assess_severity("R01", 12) == "Critical"
    assert d.assess_severity("R01", 5) == "High"
    assert d.assess_severity("R08", 12) == "High"
