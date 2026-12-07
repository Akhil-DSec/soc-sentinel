"""Seed the SQLite database from a dataset (default: mixed)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import database  # noqa: E402
from src.correlation import correlate_alerts  # noqa: E402
from src.detection import run_all_detections  # noqa: E402
from src.ingest import DATASETS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "mixed"
    db = ROOT / "soc.db"
    events = DATASETS[name]()
    alerts = run_all_detections(events)
    conn = database.init_db(db)
    database.insert_events(conn, events)
    database.insert_alerts(conn, alerts)
    stored = database.fetch_alerts(conn)
    incidents = correlate_alerts(stored)
    database.insert_incidents(conn, incidents)
    print(f"Seeded {db}: {len(events)} events, {len(alerts)} alerts, "
          f"{len(incidents)} incidents")
    conn.close()
