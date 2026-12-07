# Field Extractions — SOC Sentinel (index sec_soc)

Fields are extracted from the JSON event payload sent via HEC
(`src/splunk_hec.py` sends `index=sec_soc`, sourcetype `soc:*`) and from
the JSONL sample files in `data/`. Splunk's automatic JSON extraction
(`INDEXED_EXTRACTIONS = JSON` on the HEC input, or `KV_MODE = json` on the
sourcetype) provides these fields without manual regex:

| Field | Meaning | Example |
|---|---|---|
| `ts` / `_time` | Event timestamp | `2026-12-07T10:00:00` |
| `source` | Log source | `auth` |
| `host` | Host that generated the event | `ws-102` |
| `user` | Account involved | `j.smith` |
| `src_ip` | Source IP | `203.0.113.45` |
| `dst_ip` | Destination IP | `10.0.0.14` |
| `dst_port` | Destination port | `445` |
| `action` | What happened | `login`, `smb_connect`, `query` |
| `status` | `success` / `failure` | `failure` |
| `geo` | Login geography | `Chicago, US` |
| `bytes_out` | Outbound bytes (firewall) | `60000000` |
| `process` | Endpoint process | `malware.exe` |
| `file_hash` | Endpoint file hash | `e3b0c442...` |
| `details` | Free-text evidence | `Failed password for j.smith` |

For the `details` field, a search-time extraction is useful for DNS labels:

```
# props.conf — extract the queried domain from soc:dns details
[soc:dns]
EXTRACT-dns_query = DNS query (?<dns_query>\S+) in details
```

## Ingestion

1. HEC (live, when Splunk is available): enable HEC, create a token with
   default index `sec_soc`, set `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN`,
   press **Test Splunk connection** in the Streamlit Splunk page.
   SOC Sentinel sends alerts and events with sourcetype `soc:auth`
   (alerts) and the matching `soc:*` sourcetype per event type.
2. File upload (offline demo): upload `data/attack.jsonl` in Splunk Web
   (Settings > Add Data > Upload), set sourcetype `soc:auth` per file
   or split by the `source` field, index `sec_soc`.
3. The sample data is synthetic. No real log data is ingested anywhere
   in this lab.
