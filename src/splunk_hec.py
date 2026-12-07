"""Splunk HTTP Event Collector (HEC) client — stdlib only.

Mode is SIMULATED until a successful test_connection() call in the
current process. Setting a token alone never flips the mode to REAL.
No Splunk instance is available in this environment; see docs/SPLUNK_SETUP.md
for what remains to test on a real Splunk trial.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request


class SplunkHECClient:
    def __init__(self, url=None, token=None, verify_ssl=False):
        self.url = url or os.environ.get("SPLUNK_HEC_URL", "https://localhost:8088")
        self.token = token or os.environ.get("SPLUNK_HEC_TOKEN", "")
        self.verify_ssl = verify_ssl or os.environ.get(
            "SPLUNK_VERIFY_SSL", "false").lower() == "true"
        self._real = False

    @property
    def mode(self):
        return "REAL" if self._real else "SIMULATED"

    def _request(self, path, payload=None, timeout=10):
        ctx = None
        if self.url.startswith("https") and not self.verify_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            self.url.rstrip("/") + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Authorization": f"Splunk {self.token}",
                     "Content-Type": "application/json"},
            method="POST" if payload is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")
        except (urllib.error.URLError, OSError) as e:
            return None, str(e)

    def test_connection(self):
        """Check HEC health, then send one test event. Returns (ok, message)."""
        if not self.token:
            return False, "No HEC token configured (SPLUNK_HEC_TOKEN unset)"
        status, body = self._request("/services/collector/health")
        if status != 200:
            return False, f"HEC health check failed: HTTP {status} — {body[:200]}"
        ok, msg = self.send_event(
            {"event_type": "hec_test", "message": "SOC Sentinel connection test"},
            sourcetype="soc:auth")
        if ok:
            self._real = True
            return True, "HEC reachable; test event sent; mode is now REAL"
        return False, msg

    def send_event(self, event, index="sec_soc", sourcetype="soc:auth"):
        if not self.token:
            return False, "SIMULATED: no token configured, event not sent"
        payload = {"index": index, "sourcetype": sourcetype, "event": event}
        status, body = self._request("/services/collector/event", payload)
        if status in (200, 201):
            return True, "Event accepted by Splunk HEC"
        return False, f"HEC rejected event: HTTP {status} — {body[:200]}"

    def send_alert(self, alert):
        return self.send_event(
            {"event_type": "alert", **{k: v for k, v in alert.items()
                                       if k in ("rule_id", "title", "severity",
                                                "technique", "src_ip", "user",
                                                "host", "evidence", "count")}},
            sourcetype="soc:auth")

    def get_status(self):
        return {"mode": self.mode, "url": self.url,
                "token_configured": bool(self.token)}
