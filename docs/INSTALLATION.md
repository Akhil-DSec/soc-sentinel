# Installation

## Requirements

- Python 3.12
- No Splunk installation needed to run the lab (Splunk mode stays
  SIMULATED until you connect a real Splunk trial — see
  `docs/SPLUNK_SETUP.md`).

## Steps

```bash
git clone https://github.com/Akhil-DSec/soc-sentinel.git
cd soc-sentinel
python -m venv .venv
.venv/bin/pip install -r requirements.txt   # Windows: .venv\Scripts\pip install -r requirements.txt
.venv/bin/python scripts/generate_sample_data.py
.venv/bin/python scripts/seed_data.py mixed
.venv/bin/python cli.py --dataset attack    # exit 1: alerts found
.venv/bin/streamlit run app.py              # http://localhost:8501
```

## FastAPI (optional)

```bash
SOC_DB=soc.db .venv/bin/uvicorn src.api:app --port 8124
curl http://localhost:8124/health
curl http://localhost:8124/alerts
curl http://localhost:8124/incidents
```

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

## Troubleshooting

- `ModuleNotFoundError`: activate the venv first (`.venv/bin/activate`).
- Streamlit port busy: `streamlit run app.py --server.port 8502`.
- CLI exit 2: unknown dataset or unreadable file — check `--help`.
- Splunk test fails with connection refused: no Splunk is running;
  this is expected in the lab. Mode stays SIMULATED and nothing crashes.
