import yaml
from collections import defaultdict


class YamlRuleEngine:
    """
    Evaluates canonical OT events against rules loaded from a YAML file.
    Supports conditions: action, device_role, unauthorized_src, threshold, off_hours.
    """

    def __init__(self, rules: list[dict], authorized_sources: set = None):
        self.rules = [r for r in rules if r.get("status") == "enabled"]
        self.authorized_sources = authorized_sources or set()

    def reload_rules(self, rules: list[dict]):
        self.rules = [r for r in rules if r.get("status") == "enabled"]

    def evaluate(self, events: list[dict]) -> list[dict]:
        detections = []

        # Pre-group events for threshold detection
        write_counts = defaultdict(int)
        for event in events:
            if event["action"] == "WRITE":
                write_counts[event["src_ip"]] += 1

        for rule in self.rules:
            cond = rule.get("conditions", {})

            for event in events:
                matched = self._match(event, cond, write_counts)
                if matched:
                    detections.append({
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "severity": rule["severity"],
                        "root_cause": rule["root_cause"],
                        "event": event,
                        "description": rule.get("description", ""),
                    })

        return detections

    def _match(self, event: dict, cond: dict, write_counts: dict) -> bool:
        # Action match
        if "action" in cond and event["action"] != cond["action"]:
            return False

        # Device role match
        if "device_role" in cond:
            if event["device_role"] != cond["device_role"]:
                return False

        # Unauthorized source check
        if cond.get("unauthorized_src"):
            if event["src_ip"] in self.authorized_sources:
                return False

        # Threshold check (repeated writes from same IP)
        if "threshold" in cond:
            if write_counts.get(event["src_ip"], 0) < cond["threshold"]:
                return False

        # Off-hours check
        if cond.get("off_hours"):
            if not event.get("off_hours"):
                return False

        return True