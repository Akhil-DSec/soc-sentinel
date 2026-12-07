# Splunk Setup — connecting SOC Sentinel to a real Splunk (Windows)

> **Status: NOT TESTED HERE.** Every step below must be run on your own
> PC or a Splunk trial instance. No Splunk instance exists in this
> environment, no Splunk account exists here, and no live connection has
> been verified. Until you complete these steps and the app shows **REAL**,
> SOC Sentinel runs in **SIMULATED** mode with synthetic events — that is
> the honest default.

## What you need

- A Splunk account (free to create; needed to download Splunk).
- Splunk Enterprise trial: as published by Splunk, the download starts
  as a **60-day trial, 500 MB/day, no credit card**, then converts to
  Splunk Free (500 MB/day, no alerting). Do alert demos inside the
  60 days.

## Step 1 — Install Splunk Enterprise trial [NOT TESTED HERE]

1. Go to https://www.splunk.com, create a free account, download
   **Splunk Enterprise**.
2. Run the installer, accept defaults (Splunk Web on port 8000).
   Create an admin username/password — write it down.
3. Open http://localhost:8000 and sign in.

## Step 2 — Create the `sec_soc` index [NOT TESTED HERE]

Splunk Web: Settings → Indexes → New Index. Name: `sec_soc`.
Or copy `spl/indexes.conf` to
`$SPLUNK_HOME/etc/apps/soc_sentinel/local/indexes.conf` and restart.

## Step 3 — Enable HEC and create a token [NOT TESTED HERE]

1. Settings → Data Inputs → HTTP Event Collector → Global Settings:
   All Tokens **Enabled**, Default Index `sec_soc`, note port **8088**.
2. New Token: name `soc-sentinel`, sourcetype `soc:auth`,
   allowed/default index `sec_soc`. Copy the token value — it is shown
   once. Treat it like a password.

## Step 4 — Configure SOC Sentinel [NOT TESTED HERE]

In PowerShell, in the same terminal you will run Streamlit from:

```powershell
$env:SPLUNK_HEC_URL = "https://localhost:8088"
$env:SPLUNK_HEC_TOKEN = "paste-your-token-here"
streamlit run app.py
```

Open the Splunk page in the sidebar and press **Test Splunk connection**.
Success flips the status to **REAL**. Failure shows the exact error
(connection refused = Splunk not running; HTTP 403 = token wrong).

## Step 5 — Run the SPL queries [NOT TESTED HERE]

1. In Splunk Web, open Search & Reporting and run
   `index=sec_soc sourcetype=soc:auth` — you should see the `hec_test`
   event.
2. Upload `data/attack.jsonl` (Add Data → Upload, index `sec_soc`)
   to get the full 86-event attack dataset in Splunk.
3. Run the queries in `spl/queries/` one by one; expected outputs are
   documented in each file's header and in `docs/TEST_RESULTS.md`
   (lab counts from the Python engine, not from Splunk).
4. Import `spl/dashboard.xml` as a dashboard and create the 5 alerts
   from `spl/alerts/saved_searches.txt`.
5. Take screenshots of the dashboard and search results — those are the
   verified Splunk screenshots this project could not produce in a
   headless VM. Save them under `docs/screenshots/` with the date and
   Splunk version.

## Troubleshooting [NOT TESTED HERE]

| Symptom | Likely cause | Fix |
|---|---|---|
| `connection refused` | Splunkd not running, or wrong port | Start the Splunk service; check the HEC port |
| HTTP 403 | Token wrong, disabled, or HEC globally disabled | Re-copy the token; check Global Settings |
| HTTP 400 / events not in `sec_soc` | Index missing or token default index differs | Create the index; check token settings |
| SSL / certificate error | Self-signed cert with verification on | Leave `SPLUNK_VERIFY_SSL` unset (false) for a trial |
| Page stays SIMULATED after a good test | App restarted — REAL is per-session | Press Test again after each restart |

## What this does NOT do

- It does not make the synthetic events "real" — they stay labelled
  synthetic until real data is ingested.
- It does not certify anything or prove detection accuracy.
