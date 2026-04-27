# MITRE ATT&CK for ICS technique mapping
# https://attack.mitre.org/matrices/ics/

TECHNIQUE_MAP = [
    {
        "keywords": ["unauthorized", "write", "plc", "scada"],
        "technique_id": "T0836",
        "technique_name": "Modify Parameter",
        "tactic": "Impair Process Control",
        "url": "https://attack.mitre.org/techniques/T0836/",
    },
    {
        "keywords": ["brute", "repeated", "probe", "attempt"],
        "technique_id": "T0866",
        "technique_name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T0866/",
    },
    {
        "keywords": ["off-hours", "off_hours", "non-operational", "suspicious timing"],
        "technique_id": "T0878",
        "technique_name": "Alarm Suppression",
        "tactic": "Inhibit Response Function",
        "url": "https://attack.mitre.org/techniques/T0878/",
    },
    {
        "keywords": ["ransom", "ransomware", "encrypt"],
        "technique_id": "T0886",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T0886/",
    },
    {
        "keywords": ["worm", "trojan", "malware", "virus", "spreading", "spyware", "bot"],
        "technique_id": "T0865",
        "technique_name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T0865/",
    },
    {
        "keywords": ["phishing", "email", "attachment"],
        "technique_id": "T0865",
        "technique_name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T0865/",
    },
    {
        "keywords": ["crowdstrike", "edr", "alert", "blocked"],
        "technique_id": "T0800",
        "technique_name": "Activate Firmware Update Mode",
        "tactic": "Inhibit Response Function",
        "url": "https://attack.mitre.org/techniques/T0800/",
    },
    {
        "keywords": ["hmi", "operator", "interface"],
        "technique_id": "T0838",
        "technique_name": "Modify Alarm Settings",
        "tactic": "Impair Process Control",
        "url": "https://attack.mitre.org/techniques/T0838/",
    },
]


def tag_techniques(event: dict) -> list[dict]:
    """Return matching MITRE ATT&CK for ICS techniques for an event."""
    combined = " ".join([
        str(event.get("category", "")),
        str(event.get("symptom", "")),
        str(event.get("classification", "")),
        str(event.get("device_role", "")),
        str(event.get("action", "")),
    ]).lower()

    matched = []
    seen_ids = set()
    for entry in TECHNIQUE_MAP:
        if any(kw in combined for kw in entry["keywords"]):
            if entry["technique_id"] not in seen_ids:
                matched.append(entry)
                seen_ids.add(entry["technique_id"])

    return matched


def tag_all_events(events: list[dict]) -> list[dict]:
    """Return unique techniques across all events."""
    all_techniques = []
    seen = set()
    for event in events:
        for t in tag_techniques(event):
            if t["technique_id"] not in seen:
                all_techniques.append(t)
                seen.add(t["technique_id"])
    return all_techniques