# Future Improvements

1. Authentication and role-based access for the Streamlit console and
   FastAPI (admin / analyst / read-only), with audit logging.
2. ML baselining: IsolationForest on login times, byte volumes and DNS
   query rates per user/host, with the model retrained on lab data and
   its limitations documented.
3. Live Splunk verification: install the Splunk trial, ingest the
   sample logs, run all 22 SPL queries, and record real search results
   and screenshots (see `docs/SPLUNK_SETUP.md`).
4. Threat-intel enrichment: check source IPs against a feed (e.g. a
   local blocklist file) instead of the hard-coded lab list.
5. Alert write API with validation, so the FastAPI can accept updates
   from other tools.
6. PostgreSQL option for multi-analyst use, with migrations.
7. More datasets: insider-threat scenario, ransomware scenario,
   cloud-log source (AWS CloudTrail-style events).
8. Notification integration: email/webhook on Critical alerts.
9. Case timeline export to PDF.
10. SOAR-style response actions (block IP, disable account) as
    documented manual steps first, then optional automation behind
    approval.
