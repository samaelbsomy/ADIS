import json
from pathlib import Path
from jsonschema import Draft202012Validator


BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_SCHEMA_FILE = BASE_DIR / "rules/rule_schema.json"
DEFAULT_RULES_FILE = BASE_DIR / "rules/persistence_rules.json"


class RuleEngine:

    def __init__(self, rules_path=None, schema_path=None):
        self.rules_path = Path(rules_path) if rules_path else DEFAULT_RULES_FILE
        self.schema_path = Path(schema_path) if schema_path else DEFAULT_SCHEMA_FILE

        self.rules = []
        self.errors = []

    def load_rules(self):

        self.rules = []
        self.errors = []

        try:
            with self.schema_path.open(encoding="utf-8") as f:
                schema = json.load(f)

            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)

            with self.rules_path.open(encoding="utf-8") as f:
                data = json.load(f)

            if not isinstance(data, dict):
                raise ValueError("Invalid rules file")

            if not isinstance(data.get("rules"), list):
                raise ValueError("Rules must be a list")

            seen_ids = set()

            for rule in data["rules"]:

                if not isinstance(rule, dict):
                    self.errors.append({
                        "rule_id": "UNKNOWN",
                        "errors": ["Invalid rule object"]
                    })
                    continue

                rule_id = rule.get("rule_id", "UNKNOWN")

                validation_errors = list(validator.iter_errors(rule))

                if validation_errors:
                    self.errors.append({
                        "rule_id": rule_id,
                        "errors": [e.message for e in validation_errors]
                    })
                    continue

                if rule_id in seen_ids:
                    self.errors.append({
                        "rule_id": rule_id,
                        "errors": ["Duplicate rule ID"]
                    })
                    continue

                seen_ids.add(rule_id)

                if rule["enabled"]:
                    self.rules.append(rule)

            print("PersistenceGuard Rule Engine")
            print("----------------------------")
            print(f"Rules loaded: {len(self.rules)}")
            print(f"Rules rejected: {len(self.errors)}")

            return self.rules

        except (OSError, json.JSONDecodeError, ValueError) as e:
            self.rules = []
            self.errors.append({
                "rule_id": "FILE_ERROR",
                "errors": [str(e)]
            })

            print(f"Loading failed: {e}")
            return []


if __name__ == "__main__":
    engine = RuleEngine()
    engine.load_rules()
