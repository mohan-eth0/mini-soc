"""
Centralized MITRE ATT&CK mapping
Framework: MITRE ATT&CK Enterprise
"""

MITRE_MAP = {
    "SSH_BRUTE_FORCE": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "SSH_SUCCESS_AFTER_FAIL": {
        "tactic": "Initial Access",
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
    },
    "SSH_VALID_LOGIN": {
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "PORT_SCAN": {
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "SUDO_BRUTE_FORCE": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1548.003",
        "technique_name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    },
    "NEW_USER_CREATED": {
        "tactic": "Persistence",
        "technique_id": "T1136",
        "technique_name": "Create Account",
    },
    "CRON_PERSISTENCE": {
        "tactic": "Persistence",
        "technique_id": "T1053.003",
        "technique_name": "Scheduled Task / Cron",
    },
}

DEFAULT_MITRE = {
    "tactic": "Unknown",
    "technique_id": "N/A",
    "technique_name": "Unmapped Technique",
}


def get_mitre_mapping(rule_name):
    entry = MITRE_MAP.get(rule_name, DEFAULT_MITRE)
    tech_id = entry["technique_id"]
    tech_name = entry["technique_name"]
    if tech_id == "N/A":
        return "N/A"
    return f"{tech_id} ({tech_name})"
