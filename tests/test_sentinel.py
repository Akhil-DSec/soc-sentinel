"""Tests for ingestion, database, correlation, triage, reports, API, Splunk HEC."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import database as db  # noqa: E402
from src.correlation import correlate_alerts  # noqa: E402
from src.detection import run_all_detections  # noqa: E402
from src.ingest import (DATASETS, generate_attack, generate_mixed,  # noqa: E402
                        generate_normal, load_events, write_events)
from src.mitre import RULES, all_techniques  # noqa: E402
from src.models import new_alert  # noqa: E402
from src.reports import incident_report_markdown, incident_report_json, shift_handoff  # noqa: E402
from src.splunk_hec import SplunkHECClient  # noqa: E402
from src.triage import can_transition, validate_disposition, validate_transition  # noqa: E402


# --- ingestion ---
def test_datasets_deterministic():
    assert generate_normal() == generate_normal()
    assert generate_attack() == generate_attack()


def test_normal_dataset_has_five_sources():
    srcs = {e["source"] for e in generate_normal()}
    assert srcs == {"auth", "firewall", "endpoint", "dns", "web"}


def test_dataset_event_counts():
    assert len(generate_normal()) == 180
    assert len(generate_attack()) == 86
    assert len(generate_mixed()) == 233


def test_write_and_load_roundtrip(tmp_path):
    p = tmp_path / "events.jsonl"
    assert write_events(generate_normal(), p) == 180
    assert len(load_events(p)) == 180


def test_all_datasets_known():
    assert set(DATASETS) == {"normal", "attack", "mixed"}


# --- database ---
def test_db_roundtrip(tmp_path):
    conn = db.init_db(tmp_path / "t.db")
    events = generate_normal()
    assert db.insert_events(conn, events) == 180
    alerts = run_all_detections(events)
    assert db.insert_alerts(conn, alerts) == 0
    assert db.counts(conn)["events"] == 180
    assert db.fetch_events(conn, limit=5)[0]["source"] in (
        "auth", "firewall", "endpoint", "dns", "web")
    conn.close()


def test_db_alert_update(tmp_path):
    conn = db.init_db(tmp_path / "t.db")
    alerts = run_all_detections(generate_attack())
    db.insert_alerts(conn, alerts)
    stored = db.fetch_alerts(conn)
    first = stored[0]
    assert db.update_alert(conn, first["id"], status="Triaged",
                           disposition="True Positive", notes="confirmed")
    updated = db.fetch_alerts(conn, status="Triaged")
    assert len(updated) == 1 and updated[0]["disposition"] == "True Positive"
    conn.close()


def test_db_fetch_filters(tmp_path):
    conn = db.init_db(tmp_path / "t.db")
    db.insert_alerts(conn, run_all_detections(generate_attack()))
    assert len(db.fetch_alerts(conn, severity="Critical")) == 3
    assert len(db.fetch_alerts(conn, rule_id="R02")) == 1
    conn.close()


# --- correlation ---
def test_correlation_groups_brute_force_chain():
    alerts = run_all_detections(generate_attack())
    incidents = correlate_alerts(alerts)
    assert len(incidents) >= 1
    big = max(incidents, key=lambda i: len(i["alert_ids"]))
    assert len(big["alert_ids"]) >= 5
    assert big["severity"] == "Critical"


def test_correlation_empty():
    assert correlate_alerts([]) == []


def test_correlation_single_medium_no_incident():
    a = new_alert("R04", "Odd-Hour Authentication", "Medium", "T1078",
                  first_seen="2026-12-07T02:30:00", last_seen="2026-12-07T02:30:00")
    assert correlate_alerts([a]) == []


def test_correlation_single_critical_is_incident():
    a = new_alert("R02", "Brute-Force Attack", "Critical", "T1110.001",
                  first_seen="2026-12-07T08:00:00", last_seen="2026-12-07T08:09:00")
    inc = correlate_alerts([a])
    assert len(inc) == 1 and inc[0]["severity"] == "Critical"


# --- triage ---
def test_valid_transitions():
    ok, _ = validate_transition("New", "Triaged")
    assert ok
    ok, _ = validate_transition("Investigating", "Contained")
    assert ok
    ok, _ = validate_transition("Resolved", "Closed")
    assert ok


def test_invalid_transitions():
    ok, msg = validate_transition("New", "Resolved")
    assert not ok and "not allowed" in msg
    ok, _ = validate_transition("Closed", "New")
    assert not ok


def test_can_transition_and_dispositions():
    assert can_transition("Triaged", "Investigating")
    assert not can_transition("Closed", "Investigating")
    assert validate_disposition("True Positive")
    assert not validate_disposition("Maybe")


# --- MITRE ---
def test_all_rules_have_mitre_mapping():
    assert len(RULES) == 12
    for rid, r in RULES.items():
        assert r["technique"].startswith("T")
        assert r["tactic"] and r["technique_name"]


def test_all_techniques_unique():
    techs = all_techniques()
    ids = [t[0] for t in techs]
    assert len(ids) == len(set(ids)) and len(ids) >= 8


# --- reports ---
def _sample_incident():
    alerts = run_all_detections(generate_attack())
    incidents = correlate_alerts(alerts)
    return incidents[0], alerts


def test_incident_report_markdown():
    inc, alerts = _sample_incident()
    md = incident_report_markdown(inc, alerts)
    assert "Incident Response Report" in md
    assert inc["severity"] in md
    assert "Synthetic lab data" in md


def test_incident_report_json_valid():
    inc, alerts = _sample_incident()
    data = json.loads(incident_report_json(inc, alerts))
    assert data["incident"]["title"] == inc["title"]
    assert len(data["alerts"]) == len(alerts)


def test_shift_handoff_lists_open_alerts():
    alerts = run_all_detections(generate_attack())
    incidents = correlate_alerts(alerts)
    text = shift_handoff(alerts, incidents)
    assert "Shift Handoff" in text
    assert "Open alerts" in text


# --- Splunk HEC ---
def test_hec_default_simulated():
    client = SplunkHECClient(url="https://localhost:8088", token="")
    assert client.mode == "SIMULATED"


def test_hec_no_token_test_fails():
    client = SplunkHECClient(url="https://localhost:8088", token="")
    ok, msg = client.test_connection()
    assert not ok and "token" in msg.lower()


def test_hec_connection_refused_stays_simulated():
    client = SplunkHECClient(url="https://localhost:8088", token="dummy-token")
    ok, msg = client.test_connection()
    assert not ok
    assert client.mode == "SIMULATED"


def test_hec_status_shape():
    client = SplunkHECClient(url="https://localhost:8088", token="x")
    s = client.get_status()
    assert s["mode"] == "SIMULATED" and s["token_configured"] is True


# --- CLI exit codes ---
def test_cli_exit_codes(tmp_path):
    import subprocess
    root = Path(__file__).resolve().parent.parent
    # Use the interpreter running pytest (works in a venv, in CI, anywhere).
    py = sys.executable
    for dataset, expected in [("normal", 0), ("mixed", 1), ("attack", 1)]:
        r = subprocess.run([str(py), "cli.py", "--dataset", dataset,
                            "--db", str(tmp_path / f"{dataset}.db")],
                           cwd=root, capture_output=True, text=True)
        assert r.returncode == expected, (dataset, r.stdout, r.stderr)
        out = json.loads(r.stdout)
        assert out["dataset"] == dataset
