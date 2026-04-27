SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def assess_severity(detections: list[dict]) -> dict:
    """
    Compute overall severity for an incident based on its detections.
    Returns the highest severity found, plus a breakdown by level.
    """
    if not detections:
        return {"overall": "NONE", "breakdown": {}}

    breakdown = {}
    max_rank = -1
    overall = "INFO"

    for d in detections:
        sev = d.get("severity", "INFO")
        breakdown[sev] = breakdown.get(sev, 0) + 1
        rank = SEVERITY_RANK.get(sev, 0)
        if rank > max_rank:
            max_rank = rank
            overall = sev

    return {"overall": overall, "breakdown": breakdown}