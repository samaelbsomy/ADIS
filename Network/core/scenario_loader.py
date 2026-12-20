import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


class ScenarioLoadError(Exception):
    """Raised when one or more scenario files are invalid."""


class ScenarioLoader:
    CATEGORIES = ("benign", "malicious")

    REQUIRED_FIELDS = {
        "scenario_id",
        "description",
        "expected_classification",
        "events",
    }

    def __init__(self, project_root=None):
        self.project_root = (
            Path(project_root).resolve()
            if project_root
            else Path(__file__).resolve().parents[1]
        )

        self.scenarios_dir = self.project_root / "data" / "scenarios"
        self.schema_path = (
            self.project_root / "schemas" / "network_event.schema.json"
        )

        self.validator = self._load_event_validator()

    def _load_event_validator(self):
        if not self.schema_path.is_file():
            raise ScenarioLoadError(
                f"Event schema not found: {self.schema_path}"
            )

        try:
            schema = json.loads(
                self.schema_path.read_text(encoding="utf-8")
            )
            Draft202012Validator.check_schema(schema)

            return Draft202012Validator(
                schema,
                format_checker=FormatChecker(),
            )

        except Exception as error:
            raise ScenarioLoadError(
                f"Failed to load event schema: {error}"
            ) from error

    def _validate_scenario(self, scenario, path, category):
        errors = []

        if not isinstance(scenario, dict):
            return ["Scenario root must be a JSON object"]

        missing = self.REQUIRED_FIELDS - set(scenario)
        unexpected = set(scenario) - self.REQUIRED_FIELDS

        if missing:
            errors.append(f"Missing fields: {sorted(missing)}")

        if unexpected:
            errors.append(f"Unexpected fields: {sorted(unexpected)}")

        if missing:
            return errors

        for field in ("scenario_id", "description"):
            if not isinstance(scenario[field], str) or not scenario[field].strip():
                errors.append(f"{field} must be a non-empty string")

        if scenario["expected_classification"] != category:
            errors.append(
                f"Classification mismatch: expected folder '{category}', "
                f"got '{scenario['expected_classification']}'"
            )

        events = scenario["events"]

        if not isinstance(events, list) or not events:
            errors.append("events must be a non-empty list")
            return errors

        for index, event in enumerate(events):
            event_errors = sorted(
                self.validator.iter_errors(event),
                key=lambda error: list(error.absolute_path),
            )

            for error in event_errors:
                location = ".".join(
                    str(part) for part in error.absolute_path
                ) or "event"

                errors.append(
                    f"Event #{index + 1}, {location}: {error.message}"
                )

        return errors

    def load_all(self):
        if not self.scenarios_dir.is_dir():
            raise ScenarioLoadError(
                f"Scenarios directory not found: {self.scenarios_dir}"
            )

        loaded = []
        errors = []
        scenario_ids = set()
        event_ids = set()

        for category in self.CATEGORIES:
            folder = self.scenarios_dir / category

            if not folder.is_dir():
                errors.append(f"Scenario category directory not found: {folder}")
                continue

            for path in sorted(folder.glob("*.json")):
                try:
                    scenario = json.loads(
                        path.read_text(encoding="utf-8")
                    )
                except (json.JSONDecodeError, OSError) as error:
                    errors.append(f"{path.name}: {error}")
                    continue

                scenario_errors = self._validate_scenario(
                    scenario, path, category
                )

                if scenario_errors:
                    for error in scenario_errors:
                        errors.append(f"{path.name}: {error}")
                    continue

                scenario_id = scenario["scenario_id"]

                if scenario_id in scenario_ids:
                    errors.append(
                        f"{path.name}: Duplicate scenario_id '{scenario_id}'"
                    )
                    continue

                current_event_ids = [
                    event["event_id"] for event in scenario["events"]
                ]

                duplicates = (
                    set(current_event_ids) & event_ids
                )

                if len(current_event_ids) != len(set(current_event_ids)):
                    errors.append(
                        f"{path.name}: Duplicate event_id inside scenario"
                    )
                    continue

                if duplicates:
                    errors.append(
                        f"{path.name}: Duplicate event IDs: {sorted(duplicates)}"
                    )
                    continue

                scenario_ids.add(scenario_id)
                event_ids.update(current_event_ids)
                loaded.append(scenario)

        if errors:
            raise ScenarioLoadError(
                "Scenario loading failed:\n- " + "\n- ".join(errors)
            )

        if not loaded:
            raise ScenarioLoadError("No scenario files were found")

        return loaded
