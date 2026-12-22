import json
import tempfile
from pathlib import Path

from core.rule_engine import RuleEngine


def run_test():
    with open("rules/persistence_rules.json", encoding="utf-8") as file:
        data = json.load(file)

    expected_valid_count = len(data["rules"])
    data["rules"].append(data["rules"][0].copy())

    with tempfile.TemporaryDirectory() as directory:
        rules_path = Path(directory) / "duplicate_rules.json"

        rules_path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8",
        )

        engine = RuleEngine(
            rules_path=str(rules_path),
            schema_path="rules/rule_schema.json",
        )

        engine.load_rules()

        print("Loaded rules:", len(engine.rules))
        print("Rejected rules:", len(engine.errors))
        print("Errors:", engine.errors)

        assert len(engine.rules) == expected_valid_count
        print("All original rules loaded: PASS")

        assert len(engine.errors) == 1
        print("Exactly one duplicate rejected: PASS")

        assert engine.errors[0]["errors"] == ["Duplicate rule ID"]
        print("Duplicate rule ID detected correctly: PASS")

    print("TEST PASSED")


if __name__ == "__main__":
    run_test()
