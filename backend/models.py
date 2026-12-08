"""Domain constants, MITRE ATT&CK reference table, and state transition rules."""

from enum import Enum


class UserRole(str, Enum):
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"


class DetectionStatus(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


class FileState(str, Enum):
    DELIVERED = "DELIVERED"
    QUARANTINED = "QUARANTINED"
    PURGED = "PURGED"
    BLOCKED = "BLOCKED"


class DecisionStatus(str, Enum):
    AUTO_DELIVERED = "AUTO_DELIVERED"
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED_ALLOWED = "REJECTED_ALLOWED"
    POSTPONED = "POSTPONED"


class ThreatDecisionAction(str, Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    POSTPONE = "POSTPONE"


ALLOWED_THREAT_TYPES = {
    "Ransomware",
    "Trojan / Dropper",
    "Malicious Script / Remote Shell",
    "InfoStealer / Credential Harvester",
    "Data Exfiltration Anomaly",
    "Disguised Executable",
    "Benign",
}

ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

ALLOWED_MITIGATION_CODES = {
    "BLOCK_SRC_IP",
    "PURGE_STAGED_FILE",
    "ISOLATE_ENDPOINT",
    "REVOKE_CREDENTIALS",
    "ALLOW_AND_WHITELIST",
    "HOLD_FOR_FORENSICS",
    "MONITOR_NETWORK_BURST",
}

# Maintained MITRE ATT&CK reference catalog so the AI never invents technique IDs
MITRE_ATTACK_CATALOG: dict[str, str] = {
    "T1486": "Data Encrypted for Impact",
    "T1204.002": "User Execution: Malicious File",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1036.007": "Masquerading: Double File Extension",
    "T1036.008": "Masquerading: Masquerade File Type",
    "T1027": "Obfuscated Files or Information",
    "T1003": "OS Credential Dumping",
    "T1555": "Credentials from Password Stores",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1071": "Application Layer Protocol",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1053.003": "Scheduled Task/Job: Cron",
    "NONE": "No Adversarial Technique Observed",
}

DEFAULT_MITRE_BY_THREAT_TYPE: dict[str, tuple[str, str]] = {
    "Ransomware": ("T1486", MITRE_ATTACK_CATALOG["T1486"]),
    "Trojan / Dropper": ("T1204.002", MITRE_ATTACK_CATALOG["T1204.002"]),
    "Malicious Script / Remote Shell": ("T1059", MITRE_ATTACK_CATALOG["T1059"]),
    "InfoStealer / Credential Harvester": ("T1555", MITRE_ATTACK_CATALOG["T1555"]),
    "Data Exfiltration Anomaly": ("T1041", MITRE_ATTACK_CATALOG["T1041"]),
    "Disguised Executable": ("T1036.008", MITRE_ATTACK_CATALOG["T1036.008"]),
    "Benign": ("NONE", MITRE_ATTACK_CATALOG["NONE"]),
}

# Valid state transitions for human-in-the-loop analyst decisions
ELIGIBLE_DECISION_STATES = {
    DecisionStatus.PENDING.value,
    DecisionStatus.POSTPONED.value,
}
