# Limitations

- **All data is synthetic.** No real logs, users, hosts, or incidents.
  Results demonstrate that the code works on the lab datasets; they say
  nothing about detection accuracy, precision, recall, or false-positive
  rates on real data. No such metrics are claimed anywhere in this repo.
- **No Splunk was installed or run here.** The 22 SPL queries, dashboard
  XML, saved-search alerts, and HEC client are written and validated for
  syntax/structure only. They have not been executed against a real
  Splunk instance. See `docs/SPLUNK_SETUP.md` for what remains to test.
- **Rule thresholds are lab choices**, not tuned baselines. A real SOC
  would baseline per environment before setting thresholds.
- **No authentication on the Streamlit console or FastAPI.** Anyone with
  access to the running app can change alert status. Auth is a future
  enhancement (see `docs/FUTURE.md`).
- **Correlation is deliberately simple** (shared src_ip/user, 60-minute
  window). It does not do entity resolution, asset criticality weighting,
  or threat-intel enrichment.
- **Real Streamlit dashboard screenshots exist under
  `docs/screenshots/`** (captured 2026-12-07 from the live app). No
  Splunk dashboard screenshots exist yet — those need a live Splunk
  instance; see `docs/SPLUNK_SETUP.md`.
- **FastAPI is read-only by design.** Alert updates happen in the
  Streamlit console or directly in SQLite.
- **scikit-learn is in requirements for future ML work** (e.g. IsolationForest
  baselining) but is not used by the current rule engine; the detection
  in this version is purely rule-based.
