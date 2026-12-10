# Ownership

SOC Sentinel was built by Akhil Reddy Bade as a portfolio project to
demonstrate SOC engineering skills: log ingestion, detection-rule
development, MITRE ATT&CK mapping, alert triage, incident correlation,
Splunk SPL, and HEC integration.

- All code, queries, and documentation in this repository were written
  for this project. No code was copied from an employer or client.
- All data is synthetic and invented (users, hosts, IPs, events).
  No real log data, no real incident, no real customer data is used.
- Test results in `docs/TEST_RESULTS.md` are the actual outputs of
  running the code in this environment on 2026-12-07.
- Splunk was not installed or run here; the Splunk artefacts are
  configurations and queries prepared for a real Splunk trial, and
  `docs/SPLUNK_SETUP.md` lists exactly what remains to be tested.
- To verify ownership live: run `pytest`, run `cli.py --dataset attack`,
  open the Streamlit console, and walk through an alert investigation.
