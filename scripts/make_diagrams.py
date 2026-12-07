"""Generate architecture diagram + charts from a real run."""
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.detection import run_all_detections  # noqa: E402
from src.ingest import DATASETS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
(DOCS / "screenshots").mkdir(parents=True, exist_ok=True)


def architecture():
    fig, ax = plt.subplots(figsize=(12, 7))
    ax.set_xlim(0, 12); ax.set_ylim(0, 7); ax.axis("off")
    boxes = [
        (0.5, 5.5, 2.5, 1.0, "Synthetic log\nsources\n(auth/fw/ep/dns/web)"),
        (3.5, 5.5, 2.5, 1.0, "Ingest\n(src/ingest.py)\nseed 42"),
        (6.5, 5.5, 2.5, 1.0, "Detection rules\nR01–R12\n(src/detection.py)"),
        (9.5, 5.5, 2.0, 1.0, "MITRE ATT&CK\nmapping"),
        (3.5, 3.5, 2.5, 1.0, "Correlation\n(src/correlation.py)"),
        (6.5, 3.5, 2.5, 1.0, "Triage workflow\n(src/triage.py)"),
        (0.5, 3.5, 2.5, 1.0, "SQLite\nsoc.db"),
        (0.5, 1.5, 2.5, 1.0, "Streamlit console\n(app.py)"),
        (3.5, 1.5, 2.5, 1.0, "FastAPI\n/src/api.py"),
        (6.5, 1.5, 2.5, 1.0, "Splunk HEC\n(src/splunk_hec.py)"),
        (9.5, 1.5, 2.0, 1.0, "Splunk\nsec_soc index"),
    ]
    for x, y, w, h, text in boxes:
        ax.add_patch(plt.Rectangle((x, y), w, h, fill=True,
                                   facecolor="#dbeafe", edgecolor="#1e40af"))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=9)
    for (x1, y1, x2, y2) in [(3.0, 6.0, 3.5, 6.0), (6.0, 6.0, 6.5, 6.0),
                             (9.0, 6.0, 9.5, 6.0), (7.7, 5.5, 7.7, 4.5),
                             (6.5, 4.0, 6.0, 4.0), (3.5, 4.0, 3.0, 4.0),
                             (1.7, 3.5, 1.7, 2.5), (3.0, 2.0, 3.5, 2.0),
                             (6.0, 2.0, 6.5, 2.0), (9.0, 2.0, 9.5, 2.0)]:
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="->", color="#1e40af"))
    ax.set_title("SOC Sentinel — Architecture (synthetic lab)", fontsize=13)
    fig.savefig(DOCS / "architecture.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("docs/architecture.png")


def charts():
    alerts = run_all_detections(DATASETS["attack"]())
    df = pd.DataFrame(alerts)
    sev = df["severity"].value_counts()
    fig, ax = plt.subplots(figsize=(7, 4))
    sev.reindex(["Critical", "High", "Medium", "Low"]).dropna().plot(
        kind="bar", ax=ax, color=["#b91c1c", "#ea580c", "#ca8a04", "#2563eb"])
    ax.set_title("Attack dataset: alerts by severity (synthetic)")
    ax.set_ylabel("Alerts"); fig.tight_layout()
    fig.savefig(DOCS / "screenshots" / "alerts-by-severity.png", dpi=150)
    plt.close(fig)
    rules = df["rule_id"].value_counts().sort_index()
    fig, ax = plt.subplots(figsize=(8, 4))
    rules.plot(kind="bar", ax=ax, color="#1e40af")
    ax.set_title("Attack dataset: alerts by detection rule (synthetic)")
    ax.set_ylabel("Alerts"); fig.tight_layout()
    fig.savefig(DOCS / "screenshots" / "alerts-by-rule.png", dpi=150)
    plt.close(fig)
    print("docs/screenshots/alerts-by-severity.png")
    print("docs/screenshots/alerts-by-rule.png")


if __name__ == "__main__":
    architecture()
    charts()
