# Architecture

![Architecture](architecture.png)

## Components

| Component | File | Responsibility |
|---|---|---|
| Ingest | `src/ingest.py` | Deterministic synthetic log generation (seed 42): auth, firewall, endpoint, DNS, web |
| Detection | `src/detection.py` | 12 rules R01–R12, sliding windows, thresholds |
| MITRE mapping | `src/mitre.py` | Technique/tactic for every rule; blocklists |
| Correlation | `src/correlation.py` | Group alerts by src_ip/user within 60 min into incidents |
| Triage | `src/triage.py` | Status-transition and disposition validation |
| Reports | `src/reports.py` | Incident reports (Markdown/JSON), shift handoff |
| Database | `src/database.py` | SQLite: events, alerts, incidents |
| Splunk HEC | `src/splunk_hec.py` | stdlib-urllib HEC client, SIMULATED/REAL |
| API | `src/api.py` | FastAPI read-only `/health`, `/alerts`, `/incidents` |
| Console | `app.py` | Streamlit: KPIs, queue, investigation, incidents, MITRE, handoff |
| CLI | `cli.py` | Ingest → detect → correlate → store; exit 0/1/2 |

## Data flow

```
synthetic logs (seed 42)
  -> ingest (normal / attack / mixed datasets)
  -> detection rules R01-R12
  -> alerts (SQLite)
  -> correlation (60-min window, shared src_ip/user)
  -> incidents (SQLite)
  -> Streamlit console / FastAPI / reports
  -> Splunk HEC (optional, REAL only after live test)
```

## Detection thresholds

| Rule | Threshold | Severity |
|---|---|---|
| R01 Failed login threshold | 5+ failures / user / 10 min | High |
| R02 Brute force | 10+ failures / IP / 10 min | Critical |
| R03 Known suspicious IP | any event with blocklisted IP | High |
| R04 Odd-hour auth | success 00:00–05:00 | Medium |
| R05 Impossible travel | 2 geos < 60 min apart | High |
| R06 Beaconing | 6+ allow-connections, regular interval, ≤10 KB each | High |
| R07 Port scan | 20+ distinct ports / 5 min | High |
| R08 DNS tunnelling | label ≥ 40 chars | Medium |
| R09 Privilege escalation | sudo / admin-group change | High |
| R10 Lateral movement | 4+ internal hosts via SMB/RDP | High |
| R11 Exfiltration | single flow > 50 MB | Critical |
| R12 Known-bad hash | hash on blocklist | Critical |

## Splunk

- Index `sec_soc`; sourcetypes `soc:auth`, `soc:firewall`, `soc:endpoint`,
  `soc:dns`, `soc:web` (see `spl/indexes.conf`, `spl/sourcetypes.conf`).
- 22 SPL queries in `spl/queries/`, 9-panel dashboard
  (`spl/dashboard.xml`), 5 saved-search alerts (`spl/alerts/`).
- No Splunk was installed or run here; see `docs/SPLUNK_SETUP.md`.
