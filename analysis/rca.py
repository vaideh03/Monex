from collections import Counter


def infer_root_causes(detections: list[dict]) -> list[dict]:
    """
    Aggregate root causes from all detections.
    Returns a ranked list of root cause strings with occurrence counts.
    """
    if not detections:
        return []

    cause_counter = Counter()
    for d in detections:
        cause = d.get("root_cause", "Unknown")
        cause_counter[cause] += 1

    return [
        {"cause": cause, "count": count}
        for cause, count in cause_counter.most_common()
    ]