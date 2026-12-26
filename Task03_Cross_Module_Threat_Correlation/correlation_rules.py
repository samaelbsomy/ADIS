import json
from pathlib import Path


DEFAULT_RULES_PATH = Path(__file__).parent / "rules" / "correlation_rules.json"


def load_correlation_rules(path=None):
    rules_path = Path(path) if path else DEFAULT_RULES_PATH

    with rules_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    rules = data.get("rules", [])

    if not isinstance(rules, list):
        raise ValueError("Correlation rules must be a list")

    for rule in rules:
        required = ["rule_id", "match_field", "window_seconds"]
        if any(key not in rule for key in required):
            raise ValueError("Invalid correlation rule: missing required field")

        if rule["window_seconds"] < 0:
            raise ValueError("window_seconds cannot be negative")

    return rules


def get_nested_value(data, field):
    value = data

    for part in field.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)

    return value
