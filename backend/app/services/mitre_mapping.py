from typing import Any, Dict

from app.models.security_event import Severity

MITRE_RULE_MAPPING: Dict[str, Dict[str, Any]] = {
    "brute_force": {
        "rule_name": "SSH/Auth Brute Force Attack",
        "tactic": "Credential Access (TA0006)",
        "technique": "Brute Force (T1110)",
        "severity": Severity.HIGH,
        "technique_weight": 18,
        "description": (
            "Adversary attempts repetitive password guessing or credential stuffing "
            "against authentication endpoints to gain unauthorized access."
        ),
    },
    "impossible_travel": {
        "rule_name": "Impossible Travel Authentication",
        "tactic": "Initial Access (TA0001)",
        "technique": "Valid Accounts (T1078)",
        "severity": Severity.HIGH,
        "technique_weight": 20,
        "description": (
            "Single user account authenticated from geographically distant locations "
            "within an infeasible transit window, indicating credential compromise."
        ),
    },
    "privilege_escalation": {
        "rule_name": "Privilege Escalation Attempt",
        "tactic": "Privilege Escalation (TA0004)",
        "technique": "Abuse Elevation Control Mechanism (T1548)",
        "severity": Severity.CRITICAL,
        "technique_weight": 25,
        "description": (
            "Attempt to obtain higher-level permissions on a system or network via "
            "sudo abuse, group modification, or elevation token manipulation."
        ),
    },
    "suspicious_process": {
        "rule_name": "Suspicious Process / Living-off-the-Land Execution",
        "tactic": "Execution (TA0002)",
        "technique": "Command and Scripting Interpreter (T1059)",
        "severity": Severity.CRITICAL,
        "technique_weight": 24,
        "description": (
            "Execution of obfuscated scripts, encoded PowerShell payloads, reverse "
            "shells, or known offensive security tooling."
        ),
    },
    "unusual_hour_access": {
        "rule_name": "Unusual Off-Hours Access",
        "tactic": "Defense Evasion (TA0005)",
        "technique": "Valid Accounts: Local/Domain Accounts (T1078.003)",
        "severity": Severity.MEDIUM,
        "technique_weight": 12,
        "description": (
            "Authentication or sensitive data access occurring outside established "
            "business hours, consistent with covert attacker activity."
        ),
    },
    "port_scan": {
        "rule_name": "Network Port Scanning Activity",
        "tactic": "Discovery (TA0007)",
        "technique": "Network Service Discovery (T1046)",
        "severity": Severity.MEDIUM,
        "technique_weight": 14,
        "description": (
            "Systematic probing of multiple network ports or services to enumerate "
            "reachable hosts and exploitable attack surfaces."
        ),
    },
    "ml_behavioral_anomaly": {
        "rule_name": "ML Behavioral Anomaly Detected",
        "tactic": "Exfiltration (TA0010)",
        "technique": "Automated Exfiltration / Anomalous Activity (T1020)",
        "severity": Severity.HIGH,
        "technique_weight": 17,
        "description": (
            "IsolationForest behavioral model flagged significant deviation across "
            "login frequency, access breadth, data volume, or session timing."
        ),
    },
    "threat_intel_match": {
        "rule_name": "Known Malicious IP Communication",
        "tactic": "Command and Control (TA0011)",
        "technique": "Application Layer Protocol (T1071)",
        "severity": Severity.HIGH,
        "technique_weight": 20,
        "description": (
            "Network telemetry observed traffic involving an IP address flagged on "
            "threat intelligence feeds as malicious or C2 infrastructure."
        ),
    },
}


def get_mitre_mapping(rule_key: str) -> Dict[str, Any]:
    """Return MITRE ATT&CK metadata for a given detection rule key."""
    if rule_key in MITRE_RULE_MAPPING:
        return MITRE_RULE_MAPPING[rule_key]
    return {
        "rule_name": rule_key.replace("_", " ").title(),
        "tactic": "Discovery (TA0007)",
        "technique": "System Information Discovery (T1082)",
        "severity": Severity.MEDIUM,
        "technique_weight": 10,
        "description": "Security rule triggered outside standard MITRE mapping catalog.",
    }
