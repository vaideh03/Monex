from collections import Counter
from datetime import datetime


def compute_global_stats(incidents: list[dict]) -> dict:
    """Aggregate statistics across all loaded incident files."""

    total_events      = sum(i["event_count"] for i in incidents)
    total_detections  = sum(len(i["detections"]) for i in incidents)
    total_files       = len(incidents)

    # Severity distribution across detections
    sev_counts = Counter()
    for inc in incidents:
        for d in inc["detections"]:
            sev_counts[d["severity"]] += 1

    # Category distribution across events
    cat_counts = Counter()
    for inc in incidents:
        for e in inc.get("events", []):
            cat = e.get("category", "Unknown") or "Unknown"
            cat_counts[cat] += 1

    # Status distribution
    status_counts = Counter()
    for inc in incidents:
        for e in inc.get("events", []):
            status_counts[e.get("status", "Unknown")] += 1

    # Priority distribution
    priority_counts = Counter()
    for inc in incidents:
        for e in inc.get("events", []):
            priority_counts[e.get("priority", "P3")] += 1

    # Off-hours events
    off_hours_count = sum(
        1 for inc in incidents
        for e in inc.get("events", [])
        if e.get("off_hours")
    )

    # Monthly trend (events per month)
    monthly = Counter()
    for inc in incidents:
        for e in inc.get("events", []):
            ts = e.get("timestamp")
            if ts:
                key = ts.strftime("%Y-%m")
                monthly[key] += 1

    monthly_sorted = dict(sorted(monthly.items()))

    # Top rules fired
    rule_counts = Counter()
    for inc in incidents:
        for d in inc["detections"]:
            rule_counts[d["rule_name"]] += 1

    # Device role distribution
    device_counts = Counter()
    for inc in incidents:
        for e in inc.get("events", []):
            device_counts[e.get("device_role", "UNKNOWN")] += 1

    # Average risk score
    risk_scores = [i.get("risk", {}).get("score", 0) for i in incidents]
    avg_risk = round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0

    return {
        "total_files":       total_files,
        "total_events":      total_events,
        "total_detections":  total_detections,
        "off_hours_events":  off_hours_count,
        "avg_risk_score":    avg_risk,
        "severity_dist":     dict(sev_counts.most_common()),
        "category_dist":     dict(cat_counts.most_common(10)),
        "status_dist":       dict(status_counts.most_common()),
        "priority_dist":     dict(sorted(priority_counts.items())),
        "monthly_trend":     monthly_sorted,
        "top_rules":         dict(rule_counts.most_common(5)),
        "device_dist":       dict(device_counts.most_common()),
    }