from core.rule_engine import RuleEngine


class DetectionMatcher:

    CATEGORY_ALIASES = {
        "systemd_service": "systemd"
    }

    def __init__(self):
        self.engine = RuleEngine()
        self.rules = self.engine.load_rules()

    def normalize_category(self, category):
        if not isinstance(category, str):
            return None

        category = category.strip().lower()
        return self.CATEGORY_ALIASES.get(category, category)

    def _analysis_conditions_match(self, conditions, analysis):

        analysis_keys = {
            "analysis_status",
            "risk_level",
            "indicators_any"
        }

        if not analysis_keys.intersection(conditions):
            return True

        if not isinstance(analysis, dict):
            return False

        required_status = conditions.get("analysis_status")

        if required_status is not None:
            if analysis.get("analysis_status") != required_status:
                return False

        required_risk = conditions.get("risk_level")

        if required_risk is not None:
            if analysis.get("risk_level") != required_risk:
                return False

        required_indicators = conditions.get("indicators_any")

        if required_indicators is not None:
            actual_indicators = analysis.get("indicators")

            if not isinstance(actual_indicators, list):
                return False

            if not all(
                isinstance(item, str) for item in actual_indicators
            ):
                return False

            if not any(
                indicator in actual_indicators
                for indicator in required_indicators
            ):
                return False

        return True

    def match_event(self, event):

        if not isinstance(event, dict):
            return []

        if "event" not in event or "authorized" not in event:
            print("Event rejected: missing required fields")
            return []

        if not isinstance(event["authorized"], bool):
            print("Event requires review: authorization is unknown")
            return []

        event_category = self.normalize_category(
            event.get("category")
        )

        if event_category is None:
            print("Event rejected: missing or invalid category")
            return []

        matches = []

        for rule in self.rules:
            conditions = rule["conditions"]

            rule_category = self.normalize_category(
                rule.get("category")
            )

            if event_category != rule_category:
                continue

            if event.get("event") != conditions["event"]:
                continue

            if event.get("authorized") != conditions["authorized"]:
                continue

            required_path = conditions.get("path_contains")

            if required_path is not None:
                event_path = event.get("path")

                if not isinstance(event_path, str):
                    continue

                if not isinstance(required_path, str):
                    continue

                if required_path.casefold() not in event_path.casefold():
                    continue

            if not self._analysis_conditions_match(
                conditions,
                event.get("analysis")
            ):
                continue

            matches.append({
                "rule_id": rule["rule_id"],
                "name": rule["name"],
                "severity": rule["severity"],
                "decision": rule["decision"],
                "response": rule["response"],
                "evidence": rule["evidence"]
            })

        return matches


if __name__ == "__main__":
    matcher = DetectionMatcher()

    test_event = {
        "event": "service_created",
        "authorized": False,
        "category": "systemd",
        "path": "/tmp/unknown.service"
    }

    results = matcher.match_event(test_event)

    print("\nMatcher Test")
    print("Matches:", len(results))

    for result in results:
        print(result["rule_id"], result["name"])
