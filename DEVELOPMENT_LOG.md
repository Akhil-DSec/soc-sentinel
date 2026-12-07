# Development Log

## 2026-12-07 — Build day

- Scaffolding: project layout, venv, dependencies installed
  (streamlit, fastapi, uvicorn, pandas, plotly, scikit-learn, pytest).
- Core engine: `models`, `database` (SQLite events/alerts/incidents),
  `ingest` (deterministic synthetic logs, seed 42), `mitre` (12 rules,
  MITRE mapping, blocklists), `detection` (R01–R12).
- Bugs found and fixed during testing:
  - Port-scan events were spread over 25 minutes, so the 5-minute
    window never saw 20 ports — regrouped to 5 events per minute.
  - Beaconing rule also matched the port scan (same src/dst pair, small
    bytes) — restricted beaconing to `action=allow` firewall events
    with ≤ 10 KB, which also keeps exfiltration flows out of it.
  - Correlation grouped unrelated alerts via shared host `srv-web-01`
    — host removed as a grouping key; grouping is src_ip/user only.
  - Correlation produced empty `alert_ids` because detection alerts
    carry no DB id — added a positional `_idx` fallback.
  - Test timestamps `08:00:190` were invalid seconds — fixed to
    3-second steps.
- Correlation, triage, reports, Splunk HEC client, FastAPI, CLI,
  Streamlit console built and wired.
- Splunk package: `indexes.conf`, `sourcetypes.conf`, 22 SPL queries,
  9-panel dashboard XML, 5 saved-search alerts, field extractions,
  ingestion doc, 2 worked incident investigations.
- Verification: 56 pytest tests passed (0.49 s, re-run 0.31 s);
  CLI normal exit 0 / attack exit 1 / mixed exit 1; Streamlit HTTP 200;
  FastAPI `/alerts` 13, `/incidents` 6 on the attack dataset.
  Port 8001 was already in use by an unrelated service in this
  environment, so the API was verified on port 8124.
- Docs: README, INSTALLATION, ARCHITECTURE, TECHNICAL, TEST_CASES,
  TEST_RESULTS, LIMITATIONS, FUTURE, OWNERSHIP, INTERVIEW_PREP,
  RESUME, LINKEDIN, SPLUNK_SETUP. Diagrams and charts generated from
  a real run.
