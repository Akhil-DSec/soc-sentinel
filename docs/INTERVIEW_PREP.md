# SOC Sentinel — Interview Preparation

GitHub: https://github.com/Akhil-DSec/soc-sentinel
Stack: Python, Streamlit, FastAPI, SQLite, pandas, Plotly, Splunk SPL/HEC, pytest

## GitHub description
Working SOC monitoring lab: synthetic log ingestion, 12 MITRE ATT&CK-mapped
detection rules, alert correlation, investigation workflow, Streamlit
console, FastAPI API, and a full Splunk package (22 SPL queries, dashboard,
5 alerts, HEC client). 56 pytest tests passing.

## 2-minute recruiter explanation
"SOC Sentinel is a working security operations lab I built in Python.
It ingests synthetic auth, firewall, endpoint, DNS and web logs, runs
twelve detection rules mapped to MITRE ATT&CK — things like brute force,
impossible travel, beaconing, port scans and data exfiltration — and
correlates the alerts into incidents with an investigation workflow.
There's a Streamlit console for triage, a small FastAPI API, and a full
Splunk package: twenty-two SPL queries, a dashboard, five alerts and an
HEC client. I verified it with fifty-six automated tests: the attack
dataset fires all twelve rules and the normal day fires none. Everything
is synthetic — no real logs or incidents — and the Splunk live steps are
documented as remaining work for a real trial install."

## 5-minute technical demonstration
1. **Run the CLI** — `python cli.py --dataset attack`: 86 events,
   13 alerts (3 Critical, 8 High, 2 Medium), 6 incidents, exit 1.
   Then `--dataset normal`: 0 alerts, exit 0.
2. **Open the Streamlit console** — Overview KPIs, alerts-by-severity
   chart, then the Alert Queue filtered to Critical.
3. **Investigate** — open the brute-force alert: show the MITRE
   technique (T1110.001), the evidence string, the correlated events,
   then move it New → Triaged → Investigating and set a disposition.
   Show that an illegal transition (New → Resolved) is rejected.
4. **Incidents** — open the correlated brute-force-to-exfiltration
   incident and its Markdown report; generate the shift handoff.
5. **Splunk** — show `spl/queries/q03_brute_force.spl` and the
   dashboard XML; explain the HEC client stays SIMULATED until a live
   test succeeds, and what remains to test on a trial.
6. **Tests** — `pytest tests/ -q`: 56 passed.

## 30 technical Q&A

**Q1. What problem does SOC Sentinel solve?**
A: It demonstrates the core SOC loop — ingest logs, detect, triage,
correlate, investigate, report — in a runnable lab, so the workflow can
be shown and tested instead of only described.

**Q2. Why synthetic data?**
A: Real logs contain real credentials, IPs and user activity. Synthetic
data (seed 42, deterministic) lets the lab be public, reproducible and
safe, and makes expected alert counts exact.

**Q3. How does the brute-force rule work?**
A: R02 groups failed logins by source IP and checks a 10-minute
sliding window; 10+ failures from one IP fires a Critical alert. R01
does the same per user at 5 failures (High).

**Q4. Why two brute-force rules?**
A: They answer different questions: R01 catches password spraying
against one account from many IPs; R02 catches one IP hammering many
accounts. Both fired on the attack dataset.

**Q5. How is impossible travel detected?**
A: R05 compares consecutive successful logins for one user; different
geos less than 60 minutes apart fire a High alert (Chicago 09:00 →
Berlin 09:30 in the attack dataset).

**Q6. How does beaconing detection avoid false positives from the port scan?**
A: Early testing showed the port scan matched the beaconing pattern
(same src/dst pair, small bytes). I restricted beaconing to
`action=allow` firewall events with ≤ 10 KB each — the scan is `deny`
and exfiltration flows are 60 MB, so neither matches.

**Q7. What is the port-scan threshold and why?**
A: 20+ distinct destination ports from one source in 5 minutes. It is a
lab choice, not a tuned baseline — a real SOC would baseline per
environment. The boundary is tested at 19 (silent) and 20 (fires).

**Q8. How does correlation work?**
A: Alerts are sorted by first_seen, then grouped when they share a
source IP or user and fall within 60 minutes of the previous alert in
the group. Severity is the highest alert in the group. Single
Low/Medium alerts with no relatives do not create incidents.

**Q9. Why isn't host a correlation key?**
A: Shared servers like `srv-web-01` appear in unrelated alerts and
would merge them. Testing caught this; host was removed as a key.

**Q10. What does the triage workflow enforce?**
A: The state machine New → Triaged → Investigating → Contained →
Resolved → Closed. `validate_transition()` rejects anything else, e.g.
New → Resolved, and names the allowed targets.

**Q11. What dispositions are available and what do they mean?**
A: True Positive (confirmed malicious), False Positive (rule fired on
benign activity), Benign (real activity, not a threat), Escalate (needs
a senior analyst), Undecided (default).

**Q12. How is MITRE ATT&CK used?**
A: Every rule maps to a technique and tactic in `src/mitre.py` — e.g.
brute force → T1110.001, lateral movement → T1021.002, exfiltration →
T1048.003. The console has a MITRE view, and alerts carry the technique.

**Q13. What is the Splunk index and sourcetype design?**
A: One index, `sec_soc`, and five sourcetypes: `soc:auth`,
`soc:firewall`, `soc:endpoint`, `soc:dns`, `soc:web`. One index keeps
the lab simple; sourcetypes let SPL filter by log type.

**Q14. Give an example SPL query and what it returns.**
A: `q03_brute_force.spl`: failed logins binned in 10-minute windows,
counted by IP, filtered to ≥ 10. On the attack dataset it returns the
25-failure window from 203.0.113.45.

**Q15. How does the HEC client work?**
A: `src/splunk_hec.py` uses only stdlib `urllib`. It reads
`SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN` from the environment,
`test_connection()` checks `/services/collector/health` then sends one
`hec_test` event; only success flips mode to REAL in-session.

**Q16. What happens when Splunk is not available?**
A: The test returns connection refused, mode stays SIMULATED, and the
app keeps working. Verified in tests with a dummy token and no Splunk
running.

**Q17. What is in the Splunk dashboard?**
A: 9 panels: failed/successful login counts, distinct source IPs, a
failed-vs-successful timechart, top failed-login IPs, events by
sourcetype, outbound bytes by destination, DNS volume by host, and
logins by geography.

**Q18. What are the 5 saved-search alerts?**
A: Brute force (Critical, R02), known suspicious IP (High, R03), data
exfiltration (Critical, R11), privilege escalation (High, R09),
odd-hour login (Medium, R04) — each with schedule and trigger
documented in `spl/alerts/saved_searches.txt`.

**Q19. How are the datasets generated?**
A: `src/ingest.py` builds events deterministically from seed 42:
a quiet business day (180 events), an attack chain (86 events) and a
mixed day (233 events). `scripts/generate_sample_data.py` writes them
as JSONL.

**Q20. Why does the normal dataset produce zero alerts?**
A: Its logins are spread out (one per 7 minutes, internal IPs,
business hours), its DNS labels are short, and its firewall flows are
small and to well-known external IPs — all below every threshold.
That is the point: the rules must not fire on ordinary activity.

**Q21. What did the mixed dataset prove?**
A: That detection still works with background noise: 233 events,
5 alerts (R01, R02, R03, R07, R11) — the brute force, port scan and
exfiltration survive the noise, and nothing else fires.

**Q22. How is the Streamlit console structured?**
A: Sidebar for dataset loading and Splunk status; pages for Overview
(KPIs + charts), Alert Queue (severity/status/rule filters), Investigate
(alert detail, correlated events, status/disposition update),
Incidents (reports), MITRE ATT&CK, and Reports & Handoff.

**Q23. What does the FastAPI expose and why read-only?**
A: `GET /health`, `/alerts` (severity/status filters), `/incidents`.
Read-only by design: alert updates go through the console where the
transition rules are enforced. An alert-write API is a future item.

**Q24. How is data stored?**
A: SQLite (`soc.db`) with three tables — events, alerts, incidents —
plus indexes on timestamp, source IP and alert status. `src/database.py`
holds all SQL.

**Q25. How are tests organised?**
A: 56 tests: per-rule trigger/non-trigger/boundary cases, dataset-level
expectations, ingestion round-trips, DB CRUD, correlation, triage,
MITRE completeness, report generation, HEC failure paths, and CLI exit
codes via subprocess.

**Q26. What bug did testing catch in the port scan?**
A: The scan events were one per minute over 25 minutes, so the 5-minute
window never saw 20 ports and R07 never fired. I regrouped them to
5 events per minute; the rule then fires and the boundary tests pass.

**Q27. What bug did testing catch in correlation?**
A: Two: grouping by host merged unrelated alerts (fixed by removing
host as a key), and incidents had empty `alert_ids` because detection
alerts carry no DB id (fixed with a positional `_idx` fallback).

**Q28. What has NOT been verified?**
A: No Splunk search, dashboard or alert has been executed against a
real Splunk instance; no Streamlit dashboard screenshot exists (headless
VM); no detection accuracy/precision/recall is claimed. All of this is
documented in `docs/LIMITATIONS.md` and `docs/SPLUNK_SETUP.md`.

**Q29. How would you extend this to a real SOC?**
A: Replace synthetic ingestion with real forwarders, baseline thresholds
per environment, add authentication and audit logging, enrich with
threat intel, add ML baselining (IsolationForest is already in
requirements), and run the SPL against a real Splunk trial first.

**Q30. How can a recruiter verify this is your work?**
A: Run `pytest` (56 passed), run `cli.py --dataset attack` and compare
with `docs/TEST_RESULTS.md`, open the console and investigate an alert,
and read `docs/OWNERSHIP.md` — the code, queries and docs are all in
the repo and reproducible.
