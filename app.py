"""SOC Sentinel — Streamlit SOC console (synthetic lab data only)."""
import os
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src import database  # noqa: E402
from src.correlation import correlate_alerts  # noqa: E402
from src.detection import run_all_detections  # noqa: E402
from src.ingest import DATASETS  # noqa: E402
from src.mitre import RULES  # noqa: E402
from src.reports import incident_report_markdown, shift_handoff  # noqa: E402
from src.splunk_hec import SplunkHECClient  # noqa: E402
from src.triage import validate_disposition, validate_transition  # noqa: E402

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "soc.db"

st.set_page_config(page_title="SOC Sentinel", layout="wide")
st.title("🛡️ SOC Sentinel — Security Operations Console")
st.caption("Synthetic lab data only. No real systems, no real incidents.")

if "hec" not in st.session_state:
    st.session_state.hec = SplunkHECClient()


def load_db():
    conn = database.connect(DB_PATH)
    alerts = database.fetch_alerts(conn)
    incidents = database.fetch_incidents(conn)
    events = database.fetch_events(conn)
    conn.close()
    return alerts, incidents, events


def seed(dataset):
    events = DATASETS[dataset]()
    alerts = run_all_detections(events)
    conn = database.init_db(DB_PATH)
    database.insert_events(conn, events)
    database.insert_alerts(conn, alerts)
    stored = database.fetch_alerts(conn)
    database.insert_incidents(conn, correlate_alerts(stored))
    conn.close()
    return len(events), len(alerts)


with st.sidebar:
    st.header("Dataset")
    dataset = st.selectbox("Load synthetic dataset", ["mixed", "attack", "normal"])
    if st.button("Load / reload dataset"):
        n_ev, n_al = seed(dataset)
        st.success(f"Loaded {n_ev} events, {n_al} alerts")
    st.divider()
    st.header("Splunk")
    st.metric("Splunk mode", st.session_state.hec.mode)
    if st.button("Test Splunk connection"):
        ok, msg = st.session_state.hec.test_connection()
        (st.success if ok else st.error)(msg)
    st.caption("REAL only after a successful in-session test. "
               "See docs/SPLUNK_SETUP.md for the trial steps.")

alerts, incidents, events = load_db()
if not events:
    st.info("No data loaded yet — pick a dataset in the sidebar and press Load.")
    st.stop()

df = pd.DataFrame(alerts)
page = st.sidebar.radio("Page", ["Overview", "Alert Queue", "Investigate",
                                 "Incidents", "MITRE ATT&CK", "Reports & Handoff"])

if page == "Overview":
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Events", len(events))
    c2.metric("Alerts", len(alerts))
    c3.metric("Critical alerts", int((df["severity"] == "Critical").sum()) if len(df) else 0)
    c4.metric("Incidents", len(incidents))
    if len(df):
        st.subheader("Alerts by severity")
        st.plotly_chart(px.bar(df["severity"].value_counts().reset_index(),
                               x="severity", y="count",
                               title="Alerts by severity"), use_container_width=True)
        st.subheader("Alerts by rule")
        st.plotly_chart(px.bar(df["rule_id"].value_counts().reset_index(),
                               x="rule_id", y="count",
                               title="Alerts by detection rule"), use_container_width=True)
        st.subheader("Events by source")
        edf = pd.DataFrame(events)
        st.plotly_chart(px.bar(edf["source"].value_counts().reset_index(),
                               x="source", y="count",
                               title="Events by source"), use_container_width=True)

elif page == "Alert Queue":
    sev = st.multiselect("Severity", ["Critical", "High", "Medium", "Low"],
                         default=["Critical", "High", "Medium", "Low"])
    status = st.multiselect("Status", ["New", "Triaged", "Investigating",
                                       "Contained", "Resolved", "Closed"],
                            default=["New", "Triaged", "Investigating", "Contained"])
    rule = st.multiselect("Rule", sorted(RULES), default=sorted(RULES))
    view = df[df["severity"].isin(sev) & df["status"].isin(status)
            & df["rule_id"].isin(rule)] if len(df) else df
    st.dataframe(view[["id", "rule_id", "title", "severity", "technique",
                       "src_ip", "user", "host", "status", "disposition",
                       "first_seen"]] if len(view) else view,
                 use_container_width=True)

elif page == "Investigate":
    if not len(df):
        st.info("No alerts.")
    else:
        aid = st.selectbox("Alert", df["id"].tolist(),
                           format_func=lambda i: f"#{i} [{df[df.id == i].iloc[0]['severity']}] "
                           f"{df[df.id == i].iloc[0]['title']}")
        a = df[df.id == aid].iloc[0].to_dict()
        st.subheader(f"{a['title']} — {a['severity']}")
        st.write(f"**Rule:** {a['rule_id']} — {RULES[a['rule_id']]['name']} | "
                 f"**MITRE:** {a['technique']} ({RULES[a['rule_id']]['technique_name']}) | "
                 f"**Tactic:** {RULES[a['rule_id']]['tactic']}")
        st.write(f"**Evidence:** {a['evidence']}")
        st.write(f"**Window:** {a['first_seen']} → {a['last_seen']} | "
                 f"**Source IP:** {a.get('src_ip') or 'n/a'} | **User:** {a.get('user') or 'n/a'} | "
                 f"**Host:** {a.get('host') or 'n/a'}")
        st.write(f"**Status:** {a['status']} | **Disposition:** {a['disposition']}")
        st.subheader("Correlated events")
        edf = pd.DataFrame(events)
        rel = edf[(edf["src_ip"] == a.get("src_ip")) | (edf["user"] == a.get("user"))] \
            if a.get("src_ip") or a.get("user") else edf.iloc[0:0]
        st.dataframe(rel[["ts", "source", "host", "user", "src_ip", "dst_ip",
                          "action", "status", "details"]].head(50),
                     use_container_width=True)
        st.subheader("Update investigation")
        new_status = st.selectbox("New status",
                                  ["New", "Triaged", "Investigating", "Contained",
                                   "Resolved", "Closed"], index=0)
        new_disp = st.selectbox("Disposition",
                                ["Undecided", "True Positive", "False Positive",
                                 "Benign", "Escalate"])
        notes = st.text_area("Investigation notes", value=a.get("notes") or "")
        if st.button("Save update"):
            ok, msg = validate_transition(a["status"], new_status)
            if not ok:
                st.error(msg)
            elif not validate_disposition(new_disp):
                st.error("Invalid disposition")
            else:
                conn = database.connect(DB_PATH)
                database.update_alert(conn, aid, status=new_status,
                                      disposition=new_disp, notes=notes)
                conn.close()
                st.success(f"Alert #{aid} updated: {msg}")
                st.rerun()

elif page == "Incidents":
    if not incidents:
        st.info("No incidents — correlate alerts first (done automatically on load).")
    else:
        idf = pd.DataFrame(incidents)
        st.dataframe(idf[["id", "title", "severity", "status", "src_ip", "user", "host"]],
                     use_container_width=True)
        iid = st.selectbox("Incident report", idf["id"].tolist())
        inc = [i for i in incidents if i["id"] == iid][0]
        ids = __import__("json").loads(inc["alert_ids"])
        inc_alerts = [a for a in alerts if a["id"] in ids]
        st.markdown(incident_report_markdown(inc, inc_alerts))

elif page == "MITRE ATT&CK":
    rows = [{"Rule": rid, "Name": r["name"], "Technique": r["technique"],
             "Technique name": r["technique_name"], "Tactic": r["tactic"]}
            for rid, r in sorted(RULES.items())]
    st.dataframe(pd.DataFrame(rows), use_container_width=True)

else:  # Reports & Handoff
    st.subheader("Shift handoff")
    st.markdown(shift_handoff(alerts, incidents))
    if st.button("Download handoff (Markdown)"):
        st.download_button("Download", shift_handoff(alerts, incidents),
                           file_name="shift-handoff.md")
