# SOC Sentinel — Security Operations and Incident Response

A working Security Operations Center (SOC) monitoring application built
on **synthetic log data only**. It ingests auth, firewall, endpoint, DNS
and web events, runs 12 MITRE ATT&CK-mapped detection rules, correlates
alerts into incidents, and provides an investigation workflow, a
Streamlit console, a read-only FastAPI API, and a full Splunk package
(22 SPL queries, dashboard, 5 alerts, HEC client).

**No real systems, no real incidents, no production data.** Every user,
host, IP and event in this repo is invented for the lab.

## Dashboard & Architecture

![SOC Sentinel console — live Streamlit dashboard](docs/screenshots/dashboard.png)

*Live Streamlit console running on synthetic lab data. More captures in
`docs/screenshots/`.*

![SOC Sentinel architecture](docs/architecture.png)

*Pipeline: synthetic logs → ingest → 12 detection rules → MITRE mapping
→ triage → correlation → SQLite → Streamlit console, FastAPI API, and
Splunk HEC.*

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
- GitHub Actions runs pytest on every push; see `.github/workflows/tests.yml`.

## QA, Rule Tuning, and Edge-Case Resolution

Testing surfaced five defects before release, and each was fixed in the
detection, correlation, or test-data code. The 56-test suite exercises
the rule boundaries, correlation, and triage paths involved, so
regressions in these areas surface in CI. Full detail is in
`DEVELOPMENT_LOG.md` and `docs/TEST_RESULTS.md`.

| Issue found in testing | Fix |
|---|---|
| Port-scan events spread over 25 minutes, so the 5-minute window never saw 20 ports | Regrouped to 5 events per minute |
| Beaconing rule also matched the port scan (same src/dst pair, small bytes) | Restricted beaconing to `action=allow` firewall events with ≤ 10 KB, which also keeps exfiltration flows out |
| Correlation grouped unrelated alerts via shared host `srv-web-01` | Host removed as a grouping key; grouping is src_ip/user only |
| Correlation produced empty `alert_ids` — detection alerts carry no DB id | Added a positional `_idx` fallback |
| Test timestamps `08:00:190` were invalid seconds | Fixed to 3-second steps |

## Known Limitations & Production Considerations

- **Deterministic burst datasets verify thresholds; they do not model
  low-and-slow evasion.** The lab datasets use fixed, burst-style attack
  patterns to verify rule thresholds and prevent regressions in CI. A
  production deployment needs rolling baselines, stateful entity risk
  scoring, or UEBA to catch activity spread out below fixed thresholds
  over time.
- **Splunk package validated for schema/syntax and safe fallback, not
  against a live instance.** The `.conf` files, SPL queries, dashboard
  XML, and HEC client are validated for structure and syntax; the HEC
  client falls back to SIMULATED mode when no Splunk is reachable and
  only reports REAL after a successful in-session test. Live
  verification against Splunk Enterprise — trial install per
  `docs/SPLUNK_SETUP.md`, or a Splunk Enterprise Docker container —
  has not been performed here. See `docs/LIMITATIONS.md` for the full
  list.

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
docs/                   architecture, install, technical, test cases,
                        test results, limitations, ownership,
                        splunk setup, screenshots
DEVELOPMENT_LOG.md      build log (bugs found and fixed, verification)
```

## License

MIT — see `LICENSE`. Author: Akhil Reddy Bade <badeakhil.k@gmail.com>. Contact: akhil.cyg@gmail.com.
GitHub: https://github.com/Akhil-DSec/soc-sentinel
