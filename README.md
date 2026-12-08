# SOC Sentinel — Security Operations and Incident Response

A working Security Operations Center (SOC) monitoring application built
on **synthetic log data only**. It ingests auth, firewall, endpoint, DNS
and web events, runs 12 MITRE ATT&CK-mapped detection rules, correlates
alerts into incidents, and provides an investigation workflow, a
Streamlit console, a read-only FastAPI API, and a full Splunk package
(22 SPL queries, dashboard, 5 alerts, HEC client).

**No real systems, no real incidents, no production data.** Every user,
host, IP and event in this repo is invented for the lab.

## What it does

- **Detection (12 rules):** failed-login threshold, brute force, known
  suspicious IP, odd-hour auth, impossible travel, beaconing/C2 heartbeat,
  port scan, DNS tunnelling, privilege escalation, lateral movement,
  data exfiltration, known-bad file hash.
- **Correlation:** alerts sharing a source IP or user within 60 minutes
  become one incident, severity = highest alert severity.
- **Investigation workflow:** New → Triaged → Investigating → Contained
  → Resolved → Closed, with dispositions (True Positive / False Positive /
  Benign / Escalate) and notes. Illegal transitions are rejected.
- **Splunk:** HEC client (`src/splunk_hec.py`, SIMULATED until a live
  test succeeds), `spl/` with `indexes.conf`, `sourcetypes.conf`,
  22 SPL queries, a 9-panel dashboard, 5 saved-search alerts, field
  extractions, ingestion docs, and 2 worked incident investigations.
- **API:** FastAPI read-only endpoints `/health`, `/alerts`, `/incidents`.

## Verified lab results (2026-12-07)

| Dataset | Events | Alerts | Incidents | Exit |
|---|---|---|---|---|
| normal | 180 | 0 | 0 | 0 |
| attack | 86 | 13 (3 Critical, 8 High, 2 Medium) | 6 | 1 |
| mixed | 233 | 5 (2 Critical, 3 High) | 3 | 1 |

- **56 pytest tests passed** (0.49 s).
- Streamlit smoke test: **HTTP 200**.
- FastAPI: `/alerts` returned 13 alerts, 3 Critical; `/incidents` 6.

## Quick start

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/generate_sample_data.py
.venv/bin/python cli.py --dataset attack
.venv/bin/streamlit run app.py
```

See `docs/INSTALLATION.md`. Splunk setup is in `docs/SPLUNK_SETUP.md`
— **not tested here**; a real Splunk trial is needed for the live steps.

## Project structure

```
app.py                  Streamlit SOC console
cli.py                  Detection CLI (exit 0/1/2)
src/                    models, database, ingest, detection, correlation,
                        triage, mitre, reports, splunk_hec, api
spl/                    indexes.conf, sourcetypes.conf, queries/ (22 SPL),
                        dashboard.xml, alerts/, FIELD_EXTRACTIONS.md,
                        INCIDENT_INVESTIGATIONS.md
data/                   normal.jsonl, attack.jsonl, mixed.jsonl (synthetic)
scripts/                generate_sample_data.py, seed_data.py, make_diagrams.py
tests/                  56 pytest tests
docs/                   architecture, install, technical, test results,
                        resume, LinkedIn, interview prep
```

## License

MIT — see `LICENSE`. Author: Akhil-Bade <badeakhil.k@gmail.com>. Contact: akhil.cyg@gmail.com.
GitHub: https://github.com/Akhil-DSec/soc-sentinel
