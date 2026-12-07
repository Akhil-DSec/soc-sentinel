"""CLI: ingest a dataset, run detections, correlate, store results.

Exit codes: 0 = no alerts, 1 = alerts found, 2 = error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src import database  # noqa: E402
from src.correlation import correlate_alerts  # noqa: E402
from src.detection import run_all_detections  # noqa: E402
from src.ingest import DATASETS, load_events  # noqa: E402


def run(dataset, db_path, data_file=None):
    if data_file:
        events = load_events(data_file)
    elif dataset in DATASETS:
        events = DATASETS[dataset]()
    else:
        print(f"Unknown dataset: {dataset}", file=sys.stderr)
        return 2
    alerts = run_all_detections(events)
    conn = database.init_db(db_path)
    database.insert_events(conn, events)
    database.insert_alerts(conn, alerts)
    stored = database.fetch_alerts(conn)
    incidents = correlate_alerts(stored)
    database.insert_incidents(conn, incidents)
    by_sev = {}
    for a in alerts:
        by_sev[a["severity"]] = by_sev.get(a["severity"], 0) + 1
    print(json.dumps({
        "dataset": dataset, "events": len(events), "alerts": len(alerts),
        "by_severity": by_sev, "incidents": len(incidents),
        "rules_fired": sorted({a["rule_id"] for a in alerts}),
    }, indent=2))
    conn.close()
    return 1 if alerts else 0


def main():
    p = argparse.ArgumentParser(description="SOC Sentinel CLI")
    p.add_argument("--dataset", default="mixed", choices=list(DATASETS))
    p.add_argument("--db", default="soc.db")
    p.add_argument("--file", default=None, help="JSONL event file instead of a dataset")
    args = p.parse_args()
    sys.exit(run(args.dataset, args.db, data_file=args.file))


if __name__ == "__main__":
    main()
