# Sample Incident Investigations — SOC Sentinel (synthetic data)

## Investigation 1 — Brute-force to exfiltration chain (attack dataset)

**What happened (synthetic):** At 10:00, source IP 203.0.113.45 made 25
failed logins for `j.smith` in 10 minutes (rules R01, R02 — Critical),
then logged in successfully. The same host (`ws-102`) then ran a port
scan (R07), escalated privileges (R09), moved laterally to 5 internal
hosts via SMB (R10), beaconed to 203.0.113.45 every 5 minutes (R06),
sent long-label DNS queries (R08), transferred 180 MB out in 3 flows
(R11), and ran a process with a known-bad hash (R12).

**SPL used:**
- `q03_brute_force.spl` — confirmed 25 failures in 10 minutes from one IP.
- `q04_success_after_brute_force.spl` — confirmed the success that followed.
- `q07_suspicious_ip_traffic.spl` — all events for 203.0.113.45.
- `q13_lateral_movement.spl` — 5 SMB targets from `ws-102`.
- `q14_exfiltration.spl` — 3 flows over 50 MB to the same IP.

**Classification:** True Positive, Critical. Correlated incident with
10 alerts (see `python cli.py --dataset attack` output).

**Response (lab playbook):** isolate `ws-102`, block 203.0.113.45 at the
firewall, reset `j.smith` credentials, remove the malicious process,
review the 3 exfiltrated flows, monitor for recurrence.

## Investigation 2 — Odd-hour login and impossible travel (attack dataset)

**What happened (synthetic):** `a.patel` logged in successfully at
02:30 from 198.51.100.23 (R04, Medium; the IP is also on the lab
blocklist, R03). Separately, `m.lee` logged in from Chicago at 09:00
and from Berlin at 09:30 (R05, High — impossible travel).

**SPL used:**
- `q05_odd_hour_logins.spl` — the 02:30 login.
- `q06_impossible_travel.spl` — the Chicago → Berlin pair.
- `q20_logins_by_geo.spl` — geography summary for the day.

**Classification:** R04/R03 — True Positive, Medium/High, escalate to
the on-call analyst and confirm with `a.patel` whether the login was
theirs. R05 — True Positive, High; force a password reset for `m.lee`
and review the Berlin session.

**Note:** both investigations are worked examples over synthetic data.
No real user, host, or incident is involved.
