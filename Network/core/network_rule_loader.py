import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


class NetworkRuleLoadError(Exception):
    """Raised when network rules cannot be loaded safely."""


class NetworkRuleLoader:
    def __init__(self, project_root=None):
        self.project_root = (
            Path(project_root).resolve()
            if project_root
            else Path(__file__).resolve().parents[1]
        )

        self.rules_path = (
            self.project_root / "rules" / "network_rules.json"
        )

        self.rule_schema_path = (
            self.project_root / "schemas" / "network_rule.schema.json"
        )

        self.ioc_paths = [
            self.project_root / "data" / "reference" / "malicious_ips.json",
            self.project_root / "data" / "reference" / "malicious_domains.json",
        ]

        self.validator = self._load_rule_validator()

    def _load_rule_validator(self):
        if not self.rule_schema_path.is_file():
            raise NetworkRuleLoadError(
                f"Rule schema not found: {self.rule_schema_path}"
            )

        try:
            schema = json.loads(
                self.rule_schema_path.read_text(encoding="utf-8")
            )

            Draft202012Validator.check_schema(schema)

            return Draft202012Validator(
                schema,
                format_checker=FormatChecker(),
            )

        except Exception as error:
            raise NetworkRuleLoadError(
                f"Failed to load rule schema: {error}"
            ) from error

    def _load_ioc_index(self):
        ioc_sources = [
            (
                self.ioc_paths[0],
                self.project_root / "schemas" / "network_ioc.schema.json",
            ),
            (
                self.ioc_paths[1],
                self.project_root / "schemas" / "domain_ioc.schema.json",
            ),
        ]

        ioc_index = {}

        for data_path, schema_path in ioc_sources:
            if not data_path.is_file():
                raise NetworkRuleLoadError(
                    f"IOC data file not found: {data_path}"
                )

            if not schema_path.is_file():
                raise NetworkRuleLoadError(
                    f"IOC schema not found: {schema_path}"
                )

            try:
                data = json.loads(
                    data_path.read_text(encoding="utf-8")
                )
                schema = json.loads(
                    schema_path.read_text(encoding="utf-8")
                )

                Draft202012Validator.check_schema(schema)

                ioc_validator = Draft202012Validator(
                    schema,
                    format_checker=FormatChecker(),
                )

                errors = sorted(
                    ioc_validator.iter_errors(data),
                    key=lambda error: list(error.absolute_path),
                )

                if errors:
                    details = "; ".join(
                        error.message for error in errors
                    )
                    raise NetworkRuleLoadError(
                        f"Invalid IOC data in {data_path.name}: {details}"
                    )

                for indicator in data["indicators"]:
                    indicator_id = indicator["indicator_id"]

                    if indicator_id in ioc_index:
                        raise NetworkRuleLoadError(
                            f"Duplicate IOC ID: {indicator_id}"
                        )

                    ioc_index[indicator_id] = indicator

            except NetworkRuleLoadError:
                raise
            except Exception as error:
                raise NetworkRuleLoadError(
                    f"Failed to load IOC file {data_path.name}: {error}"
                ) from error

        return ioc_index

    def load_ioc_index(self):
        """Public interface for loading validated IOC indicators."""
        return self._load_ioc_index()

    def _validate_ioc_reference(self, rule, ioc_index):
        conditions = rule.get("conditions", {})
        indicator_ref = conditions.get("indicator_ref")

        if indicator_ref is None:
            return []

        errors = []

        indicator_id = indicator_ref["indicator_id"]
        expected_type = indicator_ref["indicator_type"]

        indicator = ioc_index.get(indicator_id)

        if indicator is None:
            return [
                f"Unknown IOC reference: {indicator_id}"
            ]

        if indicator["indicator_type"] != expected_type:
            errors.append(
                f"IOC type mismatch for {indicator_id}: "
                f"rule expects {expected_type}, "
                f"but IOC is {indicator['indicator_type']}"
            )

        if indicator["status"] != "active":
            errors.append(
                f"IOC is not active: {indicator_id}"
            )

        return errors

    def _load_rule_data(self):
        if not self.rules_path.is_file():
            raise NetworkRuleLoadError(
                f"Rules file not found: {self.rules_path}"
            )

        try:
            data = json.loads(
                self.rules_path.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError) as error:
            raise NetworkRuleLoadError(
                f"Failed to read rules file: {error}"
            ) from error

        if not isinstance(data, dict):
            raise NetworkRuleLoadError(
                "Rules file root must be a JSON object"
            )

        required_fields = {"version", "description", "rules"}
        missing = required_fields - set(data)

        if missing:
            raise NetworkRuleLoadError(
                f"Missing rules file fields: {sorted(missing)}"
            )

        if not isinstance(data["version"], str) or not data["version"].strip():
            raise NetworkRuleLoadError(
                "Rules file version must be a non-empty string"
            )

        if not isinstance(data["description"], str) or not data["description"].strip():
            raise NetworkRuleLoadError(
                "Rules file description must be a non-empty string"
            )

        if not isinstance(data["rules"], list) or not data["rules"]:
            raise NetworkRuleLoadError(
                "Rules must be a non-empty list"
            )

        unexpected = set(data) - required_fields

        if unexpected:
            raise NetworkRuleLoadError(
                f"Unexpected rules file fields: {sorted(unexpected)}"
            )

        return data

    def _validate_rules(self, rules, ioc_index):
        errors = []
        valid_rules = []
        rule_ids = set()

        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(
                    f"Rule #{index + 1}: Rule must be a JSON object"
                )
                continue

            rule_id = rule.get("rule_id", f"Rule #{index + 1}")

            if rule_id in rule_ids:
                errors.append(
                    f"{rule_id}: Duplicate rule_id"
                )
                continue

            rule_ids.add(rule_id)

            schema_errors = sorted(
                self.validator.iter_errors(rule),
                key=lambda error: list(error.absolute_path),
            )

            for error in schema_errors:
                location = ".".join(
                    str(part) for part in error.absolute_path
                ) or "rule"

                errors.append(
                    f"{rule_id}, {location}: {error.message}"
                )

            if schema_errors:
                continue

            ioc_errors = self._validate_ioc_reference(
                rule,
                ioc_index,
            )

            if ioc_errors:
                for error in ioc_errors:
                    errors.append(f"{rule_id}: {error}")
                continue

            valid_rules.append(rule)

        if errors:
            raise NetworkRuleLoadError(
                "Rule validation failed:\n- " + "\n- ".join(errors)
            )

        if not valid_rules:
            raise NetworkRuleLoadError(
                "No valid rules were found"
            )

        return valid_rules

    def load_all_with_iocs(self):
        """Load validated rules and their validated IOC index together."""
        rule_data = self._load_rule_data()
        ioc_index = self.load_ioc_index()

        valid_rules = self._validate_rules(
            rule_data["rules"],
            ioc_index,
        )

        return valid_rules, ioc_index

    def load_all(self):
        """Preserve the existing public interface."""
        rules, _ = self.load_all_with_iocs()
        return rules
