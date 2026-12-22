import json
import os
import re
import shutil
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator


BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_RULES_FILE = BASE_DIR / "rules/persistence_rules.json"
DEFAULT_SCHEMA_FILE = BASE_DIR / "rules/rule_schema.json"
DEFAULT_BACKUP_DIR = BASE_DIR / "rules/backups"
DEFAULT_HISTORY_FILE = BASE_DIR / "logs/rule_update_history.jsonl"


class RuleUpdateManager:

    def __init__(
        self,
        rules_path=None,
        schema_path=None,
        backup_dir=None,
        history_path=None
    ):
        self.rules_path = Path(rules_path or DEFAULT_RULES_FILE)
        self.schema_path = Path(schema_path or DEFAULT_SCHEMA_FILE)
        self.backup_dir = Path(backup_dir or DEFAULT_BACKUP_DIR)
        self.history_path = Path(history_path or DEFAULT_HISTORY_FILE)

        self.errors = []

    def validate_document(self, data):

        self.errors = []

        if not isinstance(data, dict):
            self.errors.append("Rules document must be an object")
            return False

        version = data.get("rules_version")

        version_pattern = (
            r"(0|[1-9][0-9]*)\."
            r"(0|[1-9][0-9]*)\."
            r"(0|[1-9][0-9]*)"
        )

        if (
            not isinstance(version, str)
            or re.fullmatch(version_pattern, version) is None
        ):
            self.errors.append(
                "Invalid rules_version: expected MAJOR.MINOR.PATCH"
            )

        rules = data.get("rules")

        if not isinstance(rules, list):
            self.errors.append("'rules' must be a list")
            return False

        try:
            with self.schema_path.open(encoding="utf-8") as file:
                schema = json.load(file)

            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)

        except (OSError, json.JSONDecodeError, ValueError) as error:
            self.errors.append(f"Schema error: {error}")
            return False

        seen_ids = set()

        for index, rule in enumerate(rules):

            if not isinstance(rule, dict):
                self.errors.append(
                    f"Rule {index}: must be an object"
                )
                continue

            rule_id = rule.get("rule_id", "UNKNOWN")

            validation_errors = list(validator.iter_errors(rule))

            if validation_errors:
                for error in validation_errors:
                    self.errors.append(
                        f"{rule_id}: {error.message}"
                    )
                continue

            if rule_id in seen_ids:
                self.errors.append(
                    f"{rule_id}: duplicate rule ID"
                )
                continue

            seen_ids.add(rule_id)

        return len(self.errors) == 0

    def validate_file(self, file_path):

        try:
            with Path(file_path).open(encoding="utf-8") as file:
                data = json.load(file)

        except (OSError, json.JSONDecodeError) as error:
            self.errors = [str(error)]
            return False

        return self.validate_document(data)

    def create_backup(self):

        if not self.rules_path.is_file():
            raise FileNotFoundError("Current rules file does not exist")

        self.backup_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%S%fZ"
        )

        backup_path = self.backup_dir / f"persistence_rules_{timestamp}.json"

        shutil.copy2(self.rules_path, backup_path)

        return backup_path

    def atomic_replace(self, source_path):

        self.rules_path.parent.mkdir(parents=True, exist_ok=True)

        temp_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.rules_path.parent,
                prefix=".rules_update_",
                delete=False
            ) as temp_file:

                temp_path = Path(temp_file.name)

                with Path(source_path).open("rb") as source:
                    shutil.copyfileobj(source, temp_file)

                temp_file.flush()
                os.fsync(temp_file.fileno())

            os.replace(temp_path, self.rules_path)
            temp_path = None

            # Persist the directory entry update where supported.
            directory_fd = None

            try:
                directory_fd = os.open(
                    self.rules_path.parent,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                os.fsync(directory_fd)

            except OSError as error:
                self.errors.append(
                    f"Replacement completed, but directory fsync failed: {error}"
                )

            finally:
                if directory_fd is not None:
                    os.close(directory_fd)

        finally:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()

    def record_history(self, action, version, backup_path, status):

        self.history_path.parent.mkdir(parents=True, exist_ok=True)

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "version": version,
            "backup": str(backup_path) if backup_path else None,
            "status": status
        }

        with self.history_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

    def update(self, candidate_path):

        candidate_path = Path(candidate_path)

        if not self.validate_file(candidate_path):
            return False

        try:
            with candidate_path.open(encoding="utf-8") as file:
                candidate_data = json.load(file)

            backup_path = self.create_backup()

            self.atomic_replace(candidate_path)

            try:
                self.record_history(
                    action="update",
                    version=candidate_data["rules_version"],
                    backup_path=backup_path,
                    status="success"
                )
            except OSError as error:
                self.errors.append(
                    f"Rules updated, but history recording failed: {error}"
                )

            return True

        except (OSError, json.JSONDecodeError, ValueError) as error:
            self.errors.append(str(error))
            return False

    def rollback(self, backup_path=None):

        if backup_path is None:

            backups = sorted(
                self.backup_dir.glob("persistence_rules_*.json"),
                reverse=True
            )

            if not backups:
                self.errors = ["No backup available"]
                return False

            backup_path = backups[0]

        backup_path = Path(backup_path)

        if not self.validate_file(backup_path):
            return False

        try:
            with backup_path.open(encoding="utf-8") as file:
                backup_data = json.load(file)

            current_backup = self.create_backup()

            self.atomic_replace(backup_path)

            try:
                self.record_history(
                    action="rollback",
                    version=backup_data["rules_version"],
                    backup_path=current_backup,
                    status="success"
                )
            except OSError as error:
                self.errors.append(
                    f"Rollback completed, but history recording failed: {error}"
                )

            return True

        except (OSError, json.JSONDecodeError, ValueError) as error:
            self.errors.append(str(error))
            return False


if __name__ == "__main__":

    manager = RuleUpdateManager()

    print("Rule Update Manager")
    print("-------------------")

    valid = manager.validate_file(manager.rules_path)

    print("Current rules valid:", valid)
    print("Validation errors:", len(manager.errors))

    for error in manager.errors:
        print(error)
