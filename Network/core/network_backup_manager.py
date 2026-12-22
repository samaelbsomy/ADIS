import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from core.network_rule_loader import (
    NetworkRuleLoader,
    NetworkRuleLoadError,
)


class NetworkBackupError(Exception):
    """Raised when backup or rollback operations fail."""


class NetworkBackupManager:
    def __init__(self, project_root=None):
        self.project_root = (
            Path(project_root).resolve()
            if project_root
            else Path(__file__).resolve().parents[1]
        )

        self.rules_path = (
            self.project_root / "rules" / "network_rules.json"
        )

        self.backup_dir = self.project_root / "backups"

    def _timestamp(self):
        return datetime.now(timezone.utc).strftime(
            "%Y%m%d_%H%M%S_%f"
        )

    def create_backup(self):
        if not self.rules_path.is_file():
            raise NetworkBackupError(
                f"Rules file not found: {self.rules_path}"
            )

        self.backup_dir.mkdir(parents=True, exist_ok=True)

        backup_path = (
            self.backup_dir
            / f"network_rules_{self._timestamp()}.json"
        )

        try:
            shutil.copy2(self.rules_path, backup_path)
        except OSError as error:
            raise NetworkBackupError(
                f"Failed to create backup: {error}"
            ) from error

        return backup_path

    def _validate_backup(self, backup_path):
        backup_path = Path(backup_path)

        if not backup_path.is_absolute():
            backup_path = self.project_root / backup_path

        try:
            backup_path = backup_path.resolve(strict=True)
        except OSError as error:
            raise NetworkBackupError(
                f"Backup file not found: {backup_path}"
            ) from error

        if not backup_path.is_file():
            raise NetworkBackupError(
                "Backup path must point to a file"
            )

        try:
            data = json.loads(
                backup_path.read_text(encoding="utf-8")
            )

            required = {"version", "description", "rules"}

            if not isinstance(data, dict):
                raise NetworkBackupError(
                    "Backup root must be a JSON object"
                )

            if set(data) != required:
                raise NetworkBackupError(
                    "Backup must contain exactly: "
                    "version, description, rules"
                )

            if (
                not isinstance(data["version"], str)
                or not data["version"].strip()
            ):
                raise NetworkBackupError(
                    "Backup version must be a non-empty string"
                )

            if (
                not isinstance(data["description"], str)
                or not data["description"].strip()
            ):
                raise NetworkBackupError(
                    "Backup description must be a non-empty string"
                )

            if not isinstance(data["rules"], list) or not data["rules"]:
                raise NetworkBackupError(
                    "Backup rules must be a non-empty list"
                )

            loader = NetworkRuleLoader(
                project_root=self.project_root
            )

            ioc_index = loader.load_ioc_index()
            loader._validate_rules(data["rules"], ioc_index)

        except NetworkBackupError:
            raise
        except (json.JSONDecodeError, OSError, NetworkRuleLoadError) as error:
            raise NetworkBackupError(
                f"Backup validation failed: {error}"
            ) from error
        except Exception as error:
            raise NetworkBackupError(
                f"Unexpected backup validation error: {error}"
            ) from error

        return backup_path

    def restore_backup(self, backup_path):
        validated_backup = self._validate_backup(backup_path)

        if not self.rules_path.is_file():
            raise NetworkBackupError(
                "Current rules file does not exist"
            )

        self.create_backup()

        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.rules_path.parent,
                prefix=".network_rules_restore_",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)

                with validated_backup.open("rb") as source:
                    shutil.copyfileobj(source, temporary_file)

                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(temporary_path, self.rules_path)

        except OSError as error:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

            raise NetworkBackupError(
                f"Rollback failed: {error}"
            ) from error

        return self.rules_path
