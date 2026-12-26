# MITRE ATT&CK Enterprise Knowledge Base Data
from typing import Dict, Any, List

MITRE_TACTICS: List[Dict[str, str]] = [
    {"id": "TA0043", "name": "Reconnaissance", "short": "recon"},
    {"id": "TA0042", "name": "Resource Development", "short": "resource-dev"},
    {"id": "TA0001", "name": "Initial Access", "short": "initial-access"},
    {"id": "TA0002", "name": "Execution", "short": "execution"},
    {"id": "TA0003", "name": "Persistence", "short": "persistence"},
    {"id": "TA0004", "name": "Privilege Escalation", "short": "priv-esc"},
    {"id": "TA0005", "name": "Defense Evasion", "short": "defense-evasion"},
    {"id": "TA0006", "name": "Credential Access", "short": "credential-access"},
    {"id": "TA0007", "name": "Discovery", "short": "discovery"},
    {"id": "TA0008", "name": "Lateral Movement", "short": "lateral-movement"},
    {"id": "TA0009", "name": "Collection", "short": "collection"},
    {"id": "TA0011", "name": "Command and Control", "short": "c2"},
    {"id": "TA0010", "name": "Exfiltration", "short": "exfiltration"},
    {"id": "TA0040", "name": "Impact", "short": "impact"},
]

MITRE_TECHNIQUES: List[Dict[str, Any]] = [
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "category_keywords": ["phishing", "spearphishing", "credential-harvesting"],
        "description": "Adversaries may send phishing messages to gain access to victim systems."
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "category_keywords": ["exploit", "cve", "vulnerability", "scanner", "rce"],
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing computer or program."
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "category_keywords": ["powershell", "bash", "cmd", "script", "dropper"],
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries."
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "category_keywords": ["c2", "command and control", "beacon", "botnet", "dns-tunneling"],
        "description": "Adversaries may communicate using application layer protocols to avoid detection/network filtering."
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "category_keywords": ["ransomware", "encryptor", "locker"],
        "description": "Adversaries may encrypt data on target systems to interrupt availability of system and network resources."
    },
    {
        "id": "T1496",
        "name": "Resource Hijacking",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "category_keywords": ["miner", "cryptominer", "coinhive", "xmrig"],
        "description": "Adversaries may leverage the resources of co-opted systems to solve resource-intensive problems such as cryptocurrency mining."
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "category_keywords": ["bruteforce", "ssh-brute", "password-guessing", "rdp-brute"],
        "description": "Adversaries may use brute force techniques to attempt access to accounts when passwords are unknown."
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "tactic_id": "TA0010",
        "category_keywords": ["exfiltration", "data-theft", "leak"],
        "description": "Adversaries may steal data by transferring it over an existing command and control channel."
    },
    {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "tactic_id": "TA0043",
        "category_keywords": ["scanner", "port-scan", "reconnaissance", "shodan", "masscan"],
        "description": "Adversaries may execute active reconnaissance scans to gather information."
    },
    {
        "id": "T1583",
        "name": "Acquire Infrastructure",
        "tactic": "Resource Development",
        "tactic_id": "TA0042",
        "category_keywords": ["domain-registration", "bulletproof", "vps", "fast-flux", "dynamic-dns"],
        "description": "Adversaries may acquire infrastructure such as domains or VPS to support operations."
    },
    {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "category_keywords": ["scheduled-task", "cron", "schtasks", "at-job", "persistence"],
        "description": "Adversaries may abuse task scheduling functionality to facilitate initial or recurring code execution."
    },
    {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "category_keywords": ["priv-esc", "privilege-escalation", "elevation", "uac-bypass"],
        "description": "Adversaries may exploit software vulnerabilities in an attempt to elevate privileges."
    },
    {
        "id": "T1027",
        "name": "Obfuscated/Encrypted Files or Information",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "category_keywords": ["obfuscated", "packing", "upx", "encrypted-payload", "evasion", "steganography"],
        "description": "Adversaries may attempt to make an executable or file difficult to discover or analyze."
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "category_keywords": ["service-discovery", "port-enumeration", "host-discovery", "nmap", "network-scan"],
        "description": "Adversaries may attempt to get a listing of services running on remote hosts."
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "category_keywords": ["lateral-movement", "remote-services", "smb", "psexec", "wmi-exec"],
        "description": "Adversaries may use Valid Accounts to log into remote services such as SSH, VNC, or RDP."
    },
    {
        "id": "T1114",
        "name": "Email Collection",
        "tactic": "Collection",
        "tactic_id": "TA0009",
        "category_keywords": ["email-harvesting", "mailbox-dump", "data-collection", "infostealer-mail"],
        "description": "Adversaries may target user email to collect sensitive information."
    }
]

def map_threat_to_mitre(threat_category: str, tags: List[str] = None) -> List[Dict[str, Any]]:
    """Maps threat category and tags to verified MITRE ATT&CK techniques without fabricated fallbacks."""
    matched = []
    combined_text = (threat_category + " " + " ".join(tags or [])).lower()

    for tech in MITRE_TECHNIQUES:
        for kw in tech["category_keywords"]:
            if kw in combined_text:
                matched.append({
                    "tactic": tech["tactic"],
                    "tactic_id": tech["tactic_id"],
                    "technique": tech["name"],
                    "technique_id": tech["id"],
                    "description": tech["description"]
                })
                break

    # Strictly return only verified matches; do not fabricate default mappings
    return matched
