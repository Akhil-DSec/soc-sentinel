# SOC Sentinel — Resume Section

**SOC Sentinel — Security Operations and Incident Response Lab**
Python, Streamlit, FastAPI, SQLite, Splunk SPL/HEC, MITRE ATT&CK | GitHub: https://github.com/Akhil-DSec/soc-sentinel

*Synthetic lab project — all logs, users, hosts and incidents are invented
for demonstration. No production data, no real incidents.*

1. Built a working SOC monitoring application in Python that ingests
   synthetic auth, firewall, endpoint, DNS and web logs into SQLite
   (180-event normal day, 86-event attack day, 233-event mixed day,
   deterministic seed 42) and runs 12 MITRE ATT&CK-mapped detection
   rules with documented sliding-window thresholds.
2. Implemented detection rules for failed-login threshold, brute force,
   known suspicious IPs, odd-hour authentication, impossible travel,
   beaconing/C2 heartbeat, port scanning, DNS tunnelling, privilege
   escalation, lateral movement, data exfiltration and known-bad file
   hashes; the attack dataset fires all 12 rules producing 13 alerts
   (3 Critical, 8 High, 2 Medium) while the normal dataset produces 0.
3. Built an alert-correlation engine that groups alerts sharing a source
   IP or user within 60 minutes into incidents (attack dataset: 6
   incidents, including a 10-alert brute-force-to-exfiltration chain)
   and an investigation workflow with enforced status transitions
   (New → Triaged → Investigating → Contained → Resolved → Closed)
   and dispositions (True Positive / False Positive / Benign / Escalate).
4. Developed a Splunk package for the `sec_soc` index with 5 sourcetypes,
   22 SPL queries covering brute force, beaconing, port scans, DNS
   tunnelling, exfiltration and impossible travel, a 9-panel dashboard,
   and 5 saved-search alerts, plus a stdlib-only HEC client that reports
   SIMULATED until a live connection test succeeds.
5. Created a Streamlit SOC console with KPIs, a filterable alert queue,
   alert investigation with correlated event timelines, incident reports,
   MITRE ATT&CK mapping views and a shift-handoff generator, plus a
   read-only FastAPI API (`/health`, `/alerts`, `/incidents`).
6. Verified the build with 56 pytest tests (trigger, non-trigger and
   boundary cases per rule, correlation, triage, reports, HEC failure
   paths, CLI exit codes 0/1/2), a Streamlit smoke test (HTTP 200), and
   CLI runs on all three datasets; documented all results, limitations
   and remaining Splunk-trial work in `docs/TEST_RESULTS.md`.
