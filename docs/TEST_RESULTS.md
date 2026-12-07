# Test Results

Run on 2026-12-07, Python 3.12.3, in this environment.

## pytest

```
$ .venv/bin/python -m pytest tests/ -q
........................................................  [100%]
56 passed in 0.49s
```

Re-run: `56 passed in 0.31s`. No failures, no skips.

## CLI — all three datasets

```
$ python cli.py --dataset normal --db /tmp/normal.db     # exit 0
{"dataset": "normal", "events": 180, "alerts": 0, "by_severity": {},
 "incidents": 0, "rules_fired": []}

$ python cli.py --dataset attack --db /tmp/attack.db     # exit 1
{"dataset": "attack", "events": 86, "alerts": 13,
 "by_severity": {"Critical": 3, "High": 8, "Medium": 2}, "incidents": 6,
 "rules_fired": ["R01","R02","R03","R04","R05","R06","R07","R08","R09","R10","R11","R12"]}

$ python cli.py --dataset mixed --db /tmp/mixed.db       # exit 1
{"dataset": "mixed", "events": 233, "alerts": 5,
 "by_severity": {"Critical": 2, "High": 3}, "incidents": 3,
 "rules_fired": ["R01","R02","R03","R07","R11"]}
```

## Streamlit smoke test

```
$ streamlit run app.py --server.port 8502 --server.headless true
$ curl -s -o /dev/null -w "%{http_code}" http://localhost:8502/
200
```

## FastAPI

```
$ SOC_DB=/tmp/attack.db uvicorn src.api:app --port 8124
GET /health     -> {"status":"ok","splunk":{"mode":"SIMULATED","url":"https://localhost:8088","token_configured":false}}
GET /alerts    -> 13 alerts
GET /alerts?severity=Critical -> 3 alerts
GET /incidents -> 6 incidents
```

Note: port 8001 was already in use in this environment by an unrelated
service during the first FastAPI check, so the API was re-tested on
port 8124. The first attempt's `/health` response came from that other
service, not from this app.

## Splunk HEC failure path

With a dummy token and no Splunk running, `test_connection()` returns
connection refused, mode stays SIMULATED, and the app does not crash.
No live Splunk connection has been tested — see `docs/SPLUNK_SETUP.md`.

## Charts

`docs/screenshots/alerts-by-severity.png` and
`docs/screenshots/alerts-by-rule.png` were generated from the real
attack-dataset run by `scripts/make_diagrams.py`, along with
`docs/architecture.png`.
