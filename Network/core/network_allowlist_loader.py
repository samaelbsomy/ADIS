import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


class NetworkAllowlistLoadError(Exception):
    """Raised when the network allowlist cannot be loaded safely."""


class NetworkAllowlistLoader:

    def __init__(self, project_root=None):
        self.project_root = (
            Path(project_root).resolve()
            if project_root
            else Path(__file__).resolve().parents[1]
        )

        self.allowlist_path = (
            self.project_root
            / "data"
            / "reference"
            / "network_allowlist.json"
        )

        self.schema_path = (
            self.project_root
            / "schemas"
            / "network_allowlist.schema.json"
        )

        self.validator = self._load_validator()

    def _load_validator(self):
        if not self.schema_path.is_file():
            raise NetworkAllowlistLoadError(
                f"Allowlist schema not found: {self.schema_path}"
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
            raise NetworkAllowlistLoadError(
                f"Failed to load allowlist schema: {error}"
            ) from error

    def load_all(self):
        if not self.allowlist_path.is_file():
            raise NetworkAllowlistLoadError(
                f"Allowlist file not found: {self.allowlist_path}"
            )

        try:
            data = json.loads(
                self.allowlist_path.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError) as error:
            raise NetworkAllowlistLoadError(
                f"Failed to read allowlist file: {error}"
            ) from error

        errors = sorted(
            self.validator.iter_errors(data),
            key=lambda error: list(error.absolute_path),
        )

        if errors:
            details = []

            for error in errors:
                location = ".".join(
                    str(part) for part in error.absolute_path
                ) or "root"

                details.append(
                    f"{location}: {error.message}"
                )

            raise NetworkAllowlistLoadError(
                "Allowlist validation failed:\n- "
                + "\n- ".join(details)
            )

        exception_ids = [
            item["exception_id"]
            for item in data["exceptions"]
        ]

        if len(exception_ids) != len(set(exception_ids)):
            raise NetworkAllowlistLoadError(
                "Duplicate exception_id found in allowlist"
            )

        return [
            item
            for item in data["exceptions"]
            if item["status"] == "active"
        ]
