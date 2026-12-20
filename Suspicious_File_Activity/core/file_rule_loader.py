import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator


class FileRuleLoadError(Exception):
    """Raised when file activity rules cannot be loaded safely."""


class FileRuleLoader:
    def __init__(
        self,
        rules_path="rules/file_rules.json",
        schema_path="schemas/file_rule.schema.json"
    ):
        self.rules_path = Path(rules_path)
        self.schema_path = Path(schema_path)
        self._all_rules = []

    def _read_json(self, path):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise FileRuleLoadError(
                f"Failed to read {path}: {error}"
            ) from error

    def load_all(self):
        schema = self._read_json(self.schema_path)
        data = self._read_json(self.rules_path)

        try:
            Draft202012Validator.check_schema(schema)
        except Exception as error:
            raise FileRuleLoadError(
                f"Invalid rule schema: {error}"
            ) from error

        if not isinstance(data, dict):
            raise FileRuleLoadError(
                "Rules file root must be a JSON object"
            )

        required_fields = {"version", "description", "rules"}

        if set(data.keys()) != required_fields:
            raise FileRuleLoadError(
                "Rules file must contain exactly: "
                "version, description, rules"
            )

        if not isinstance(data["version"], str) or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+", data["version"]
        ):
            raise FileRuleLoadError(
                "Invalid rules file version"
            )

        if not isinstance(data["description"], str) or not data["description"].strip():
            raise FileRuleLoadError(
                "Invalid rules file description"
            )

        if not isinstance(data["rules"], list):
            raise FileRuleLoadError(
                "Rules field must be a list"
            )

        validator = Draft202012Validator(schema)
        validated_rules = []
        seen_ids = set()

        for index, rule in enumerate(data["rules"]):
            errors = sorted(
                validator.iter_errors(rule),
                key=lambda error: list(error.absolute_path)
            )

            if errors:
                details = "; ".join(
                    error.message for error in errors
                )
                raise FileRuleLoadError(
                    f"Invalid rule at index {index}: {details}"
                )

            rule_id = rule["rule_id"]

            if rule_id in seen_ids:
                raise FileRuleLoadError(
                    f"Duplicate rule ID: {rule_id}"
                )

            seen_ids.add(rule_id)
            validated_rules.append(rule)

        self._all_rules = validated_rules

        return [
            rule for rule in self._all_rules
            if rule["enabled"]
        ]

    def load_all_including_disabled(self):
        self.load_all()
        return list(self._all_rules)

    def get_rule_counts(self):
        return {
            "total": len(self._all_rules),
            "enabled": sum(
                rule["enabled"] for rule in self._all_rules
            ),
            "disabled": sum(
                not rule["enabled"] for rule in self._all_rules
            )
        }
