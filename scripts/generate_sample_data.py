"""Generate deterministic sample datasets as JSONL files."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ingest import DATASETS, write_events  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data"
OUT.mkdir(exist_ok=True)

if __name__ == "__main__":
    for name, fn in DATASETS.items():
        events = fn()
        n = write_events(events, OUT / f"{name}.jsonl")
        print(f"{name}: {n} events -> data/{name}.jsonl")
