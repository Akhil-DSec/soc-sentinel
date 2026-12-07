# Test Cases

56 pytest tests in `tests/test_detection.py` and `tests/test_sentinel.py`.

## Detection rules (31 tests)

| Rule | Trigger test | Non-trigger test | Boundary test |
|---|---|---|---|
| R01 | 5 failures fire | 4 failures silent | 1 alert per user (2 users → 2 alerts) |
| R02 | 10 failures, Critical | 9 failures silent | failures split across 2 IPs silent |
| R03 | known-bad IP fires, High | clean IP silent | — |
| R04 | 02:30 login fires | 08:00 login silent | 05:00 login silent |
| R05 | Chicago→Berlin in 30 min fires | same geo silent | — |
| R06 | 6 regular beacons fire | irregular gaps silent | — |
| R07 | 20 ports fire | 19 ports silent | — |
| R08 | 45-char label fires | short label silent | — |
| R09 | sudo fires | normal process silent | — |
| R10 | 4 SMB hosts fire | 3 hosts silent | — |
| R11 | 60 MB flow fires, Critical | 100 KB flow silent | — |
| R12 | known-bad hash fires | unknown hash silent | — |

Plus dataset-level tests: normal → 0 alerts; attack → all 12 rules fire;
mixed → exactly {R01, R02, R03, R07, R11}; severity-escalation helper.

## Ingestion / database (6 tests)

Determinism (same seed → same events), five sources present, exact event
counts (180 / 86 / 233), JSONL write/load round-trip, dataset names,
DB insert/fetch/update/filter.

## Correlation / triage / MITRE (8 tests)

Brute-force chain groups into a Critical incident with ≥5 alerts; empty
input → no incidents; single Medium alert → no incident; single Critical
alert → incident; valid transitions accepted; invalid transitions
rejected with message; dispositions validated; all 12 rules have a
MITRE technique starting with `T`; ≥8 unique techniques.

## Reports / Splunk HEC / CLI (11 tests)

Incident report Markdown contains title/severity and the synthetic-data
note; JSON report parses and matches; shift handoff lists open alerts;
HEC defaults to SIMULATED; no-token test fails with a token message;
connection-refused test keeps SIMULATED; status shape; CLI exit codes
0 (normal), 1 (mixed, attack) via subprocess with real output parsed.
