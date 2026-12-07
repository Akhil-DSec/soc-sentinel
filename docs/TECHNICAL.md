# Technical Documentation

## Detection engine

`src/detection.py` implements 12 rules as pure functions over event
dicts. Each rule returns alert dicts with `rule_id`, `title`, `severity`,
MITRE `technique`, evidence string, count, and first/last seen.
`run_all_detections()` runs every rule and sorts by severity then time.

Sliding windows are implemented with a helper that filters events to
`[start, start + N minutes)`. Rules fire once per grouping key
(user, IP, host) per run — the first window that meets the threshold —
so one attack produces one alert per rule, not one per event.

## Correlation

`correlate_alerts()` sorts alerts by first_seen, then groups alerts that
share a source IP or user and fall within 60 minutes of the previous
alert in the group. A group's severity is its highest alert severity.
Single Low/Medium alerts with no related alerts do not create incidents;
single High/Critical alerts do. (Host is deliberately not a grouping
key: shared servers such as `srv-web-01` would merge unrelated alerts.)

## Triage workflow

Allowed transitions (`src/models.py`, `ALLOWED_TRANSITIONS`):

```
New -> Triaged | Closed
Triaged -> Investigating | Closed
Investigating -> Contained | Resolved | Closed
Contained -> Resolved | Closed
Resolved -> Closed | Investigating
Closed -> (none)
```

`validate_transition()` rejects anything else with a message naming the
allowed targets. Dispositions are limited to True Positive, False
Positive, Benign, Escalate, Undecided.

## Splunk HEC client

`src/splunk_hec.py` uses only the Python standard library (`urllib`).
Configuration via environment: `SPLUNK_HEC_URL` (default
`https://localhost:8088`), `SPLUNK_HEC_TOKEN` (required, no default),
`SPLUNK_VERIFY_SSL` (default false, for trial self-signed certs).
`test_connection()` checks `/services/collector/health`, then sends one
`hec_test` event; only a success flips `mode` to REAL in the current
process. With no token, sends are no-ops and the app does not crash.

## API

FastAPI, read-only. `GET /health` returns status plus Splunk mode;
`GET /alerts` accepts `severity` and `status` filters; `GET /incidents`
lists incidents. The DB path is overridable with `SOC_DB`.

## Data

All data is synthetic and deterministic (seed 42). `data/normal.jsonl`
(180 events, 0 alerts), `data/attack.jsonl` (86 events, 13 alerts),
`data/mixed.jsonl` (233 events, 5 alerts). Regenerate with
`scripts/generate_sample_data.py`.

## Testing

56 pytest tests in `tests/`: per-rule trigger / non-trigger / boundary
cases, dataset-level expectations, ingestion round-trips, DB CRUD,
correlation grouping, triage validation, MITRE completeness, report
generation, Splunk HEC failure paths, and CLI exit codes 0/1/2
(subprocess). See `docs/TEST_CASES.md` and `docs/TEST_RESULTS.md`.
