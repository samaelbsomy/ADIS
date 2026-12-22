import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator


class FileBackupError(Exception):
    """Raised when file rule backup operations fail."""


class FileBackupManager:

    def __init__(
        self,
        rules_path="rules/file_rules.json",
        schema_path="schemas/file_rule.schema.json",
        backup_dir="backups",
    ):
        self.rules_path = Path(rules_path)
        self.schema_path = Path(schema_path)
        self.backup_dir = Path(backup_dir)

    def _validate_data(self, data):
        if not isinstance(data, dict):
            raise FileBackupError(
                "Rules backup root must be a JSON object"
            )

        if set(data.keys()) != {"version", "description", "rules"}:
            raise FileBackupError(
                "Invalid rules backup structure"
            )

        if not isinstance(data["rules"], list):
            raise FileBackupError(
                "Rules field must be a list"
            )

        if not data["rules"]:
            raise FileBackupError(
                "Rules field must not be empty"
            )

        try:
            schema = json.loads(
                self.schema_path.read_text(encoding="utf-8")
            )
            Draft202012Validator.check_schema(schema)
        except Exception as error:
            raise FileBackupError(
                f"Failed to load valid rule schema: {error}"
            ) from error

        validator = Draft202012Validator(schema)
        seen_ids = set()

        for index, rule in enumerate(data["rules"]):
            errors = list(validator.iter_errors(rule))

            if errors:
                details = "; ".join(
                    error.message for error in errors
                )
                raise FileBackupError(
                    f"Invalid rule at index {index}: {details}"
                )

            rule_id = rule["rule_id"]

            if rule_id in seen_ids:
                raise FileBackupError(
                    f"Duplicate rule ID: {rule_id}"
                )

            seen_ids.add(rule_id)

        return True

    def create_backup(self):
        try:
            data = json.loads(
                self.rules_path.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as error:
            raise FileBackupError(
                f"Cannot read current rules: {error}"
            ) from error

        self._validate_data(data)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d_%H%M%S_%f")

        backup_path = self.backup_dir / (
            f"file_rules_{timestamp}.json"
        )

        backup_path.write_text(
            json.dumps(data, indent=2) + "\n",
            encoding="utf-8",
        )

        return backup_path

    def validate_backup(self, backup_path):
        backup_path = Path(backup_path)

        try:
            data = json.loads(
                backup_path.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as error:
            raise FileBackupError(
                f"Cannot read backup: {error}"
            ) from error

        return self._validate_data(data)

    def restore_backup(self, backup_path):
        backup_path = Path(backup_path)

        self.validate_backup(backup_path)

        safety_backup = self.create_backup()

        try:
            backup_data = json.loads(
                backup_path.read_text(encoding="utf-8")
            )

            self.rules_path.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            temp_path = None

            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.rules_path.parent,
                delete=False,
            ) as temporary_file:
                temp_path = Path(temporary_file.name)

                json.dump(
                    backup_data,
                    temporary_file,
                    indent=2,
                )
                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(temp_path, self.rules_path)

        except Exception as error:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()

            raise FileBackupError(
                f"Restore failed; safety backup: {safety_backup}: {error}"
            ) from error

        return safety_backup
