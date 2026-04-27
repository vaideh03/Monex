"""
Risk Score Engine
Computes a 0–100 risk score for an incident based on:
  - Severity of detections
  - Number of detections
  - Off-hours activity
  - Device criticality
  - Number of unique source IPs
  - MITRE technique count
"""

SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 5, "INFO": 1}
DEVICE_WEIGHT   = {"PLC": 10, "SCADA": 10, "RTU": 8, "HMI": 6, "SERVER": 4, "WORKSTATION": 1}


def compute_risk_score(detections: list[dict], events: list[dict], techniques: list[dict]) -> dict:
    if not detections and not events:
        return {"score": 0, "label": "NONE", "factors": {}}

    factors = {}

    # 1. Severity contribution (max 40 pts)
    sev_score = 0
    for d in detections:
        sev_score += SEVERITY_WEIGHT.get(d.get("severity", "INFO"), 1)
    sev_score = min(sev_score, 40)
    factors["Severity of Detections"] = sev_score

    # 2. Detection volume (max 15 pts)
    det_score = min(len(detections) * 3, 15)
    factors["Detection Volume"] = det_score

    # 3. Off-hours activity (max 10 pts)
    off_hours_count = sum(1 for e in events if e.get("off_hours"))
    off_score = min(off_hours_count * 2, 10)
    factors["Off-Hours Activity"] = off_score

    # 4. Device criticality (max 10 pts)
    device_score = 0
    seen_devices = set()
    for e in events:
        role = e.get("device_role", "WORKSTATION")
        if role not in seen_devices:
            device_score += DEVICE_WEIGHT.get(role, 1)
            seen_devices.add(role)
    device_score = min(device_score, 10)
    factors["Device Criticality"] = device_score

    # 5. Unique source IPs (max 10 pts — more IPs = wider attack)
    unique_ips = len(set(e.get("src_ip", "") for e in events if e.get("src_ip")))
    ip_score = min(unique_ips * 2, 10)
    factors["Unique Source IPs"] = ip_score

    # 6. MITRE technique breadth (max 15 pts)
    tech_score = min(len(techniques) * 5, 15)
    factors["MITRE Technique Coverage"] = tech_score

    total = sum(factors.values())
    total = min(total, 100)

    if total >= 75:
        label = "CRITICAL"
    elif total >= 50:
        label = "HIGH"
    elif total >= 25:
        label = "MEDIUM"
    elif total > 0:
        label = "LOW"
    else:
        label = "NONE"

    return {"score": total, "label": label, "factors": factors}