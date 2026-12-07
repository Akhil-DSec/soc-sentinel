"""MITRE ATT&CK mapping for every SOC Sentinel detection rule.

Technique IDs/names follow MITRE ATT&CK Enterprise. This lab maps rules to
techniques for triage context; it does not claim coverage of the full matrix.
"""
from __future__ import annotations

RULES = {
    "R01": {"name": "Failed Login Threshold", "technique": "T1110.001",
            "technique_name": "Brute Force: Password Guessing",
            "tactic": "Credential Access",
            "description": "5+ failed logins for one account in 10 minutes."},
    "R02": {"name": "Brute-Force Attack", "technique": "T1110.001",
            "technique_name": "Brute Force: Password Guessing",
            "tactic": "Credential Access",
            "description": "10+ failed logins from one IP in 10 minutes."},
    "R03": {"name": "Known Suspicious IP", "technique": "T1071.001",
            "technique_name": "Application Layer Protocol: Web Protocols",
            "tactic": "Command and Control",
            "description": "Traffic to/from an IP on the lab blocklist."},
    "R04": {"name": "Odd-Hour Authentication", "technique": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Initial Access",
            "description": "Successful login between 00:00 and 05:00 local time."},
    "R05": {"name": "Impossible Travel", "technique": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Initial Access",
            "description": "Two successful logins from distant locations < 60 min apart."},
    "R06": {"name": "Beaconing / C2 Heartbeat", "technique": "T1071.001",
            "technique_name": "Application Layer Protocol: Web Protocols",
            "tactic": "Command and Control",
            "description": "Regular-interval outbound connections to one external IP."},
    "R07": {"name": "Port Scan", "technique": "T1046",
            "technique_name": "Network Service Discovery",
            "tactic": "Discovery",
            "description": "20+ distinct destination ports from one host in 5 minutes."},
    "R08": {"name": "DNS Tunnelling Indicators", "technique": "T1071.004",
            "technique_name": "Application Layer Protocol: DNS",
            "tactic": "Command and Control",
            "description": "Unusually long DNS labels or high query volume to one domain."},
    "R09": {"name": "Privilege Escalation", "technique": "T1068",
            "technique_name": "Exploitation for Privilege Escalation",
            "tactic": "Privilege Escalation",
            "description": "sudo/admin-group change or privileged process spawn."},
    "R10": {"name": "Lateral Movement", "technique": "T1021.002",
            "technique_name": "Remote Services: SMB/Windows Admin Shares",
            "tactic": "Lateral Movement",
            "description": "One source host connecting to 4+ internal hosts via SMB/RDP."},
    "R11": {"name": "Data Exfiltration", "technique": "T1048.003",
            "technique_name": "Exfiltration Over Unencrypted Non-C2 Protocol",
            "tactic": "Exfiltration",
            "description": "Large outbound transfer (> 50 MB in one flow or 100 MB in 10 min)."},
    "R12": {"name": "Known-Bad File Hash", "technique": "T1105",
            "technique_name": "Ingress Tool Transfer",
            "tactic": "Command and Control",
            "description": "Endpoint process with a hash on the lab blocklist."},
}

KNOWN_BAD_IPS = {"203.0.113.45", "198.51.100.23", "192.0.2.99"}
KNOWN_BAD_HASHES = {"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "d41d8cd98f00b204e9800998ecf8427e"}


def rule_info(rule_id):
    return RULES[rule_id]


def all_techniques():
    """Return sorted unique (technique, name, tactic) tuples."""
    seen = {}
    for r in RULES.values():
        seen[r["technique"]] = (r["technique_name"], r["tactic"])
    return sorted((t, n, tac) for t, (n, tac) in seen.items())
