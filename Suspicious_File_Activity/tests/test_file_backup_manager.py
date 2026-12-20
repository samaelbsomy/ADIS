import json
import shutil
import tempfile
import unittest
from pathlib import Path

from core.file_backup_manager import (
    FileBackupManager,
    FileBackupError,
)


class FileBackupManagerTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        self.rules_path = self.root / "rules" / "file_rules.json"
        self.schema_path = self.root / "schemas" / "file_rule.schema.json"
        self.backup_dir = self.root / "backups"

        self.rules_path.parent.mkdir(parents=True)
        self.schema_path.parent.mkdir(parents=True)

        shutil.copy2(
            "rules/file_rules.json",
            self.rules_path,
        )
        shutil.copy2(
            "schemas/file_rule.schema.json",
            self.schema_path,
        )

        self.manager = FileBackupManager(
            rules_path=self.rules_path,
            schema_path=self.schema_path,
            backup_dir=self.backup_dir,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def read_rules(self):
        return json.loads(
            self.rules_path.read_text(encoding="utf-8")
        )

    def write_rules(self, data):
        self.rules_path.write_text(
            json.dumps(data, indent=2) + "\n",
            encoding="utf-8",
        )

    def test_create_backup_and_validate_it(self):
        backup_path = self.manager.create_backup()

        self.assertTrue(backup_path.exists())
        self.assertTrue(self.manager.validate_backup(backup_path))

        backup_data = json.loads(
            backup_path.read_text(encoding="utf-8")
        )
        self.assertEqual(backup_data, self.read_rules())

    def test_invalid_backup_is_rejected(self):
        backup_path = self.backup_dir / "invalid_backup.json"
        self.backup_dir.mkdir(parents=True, exist_ok=True)

        invalid_data = self.read_rules()
        invalid_data["rules"][0]["severity"] = "invalid-severity"

        backup_path.write_text(
            json.dumps(invalid_data, indent=2),
            encoding="utf-8",
        )

        with self.assertRaises(FileBackupError):
            self.manager.validate_backup(backup_path)

    def test_restore_creates_safety_backup(self):
        original_data = self.read_rules()
        backup_path = self.manager.create_backup()

        changed_data = self.read_rules()
        changed_data["version"] = "1.0.1"
        self.write_rules(changed_data)

        safety_backup = self.manager.restore_backup(backup_path)

        self.assertTrue(safety_backup.exists())
        self.assertEqual(self.read_rules(), original_data)

        safety_data = json.loads(
            safety_backup.read_text(encoding="utf-8")
        )
        self.assertEqual(safety_data, changed_data)

    def test_invalid_backup_does_not_change_current_rules(self):
        original_data = self.read_rules()

        invalid_path = self.backup_dir / "invalid_restore.json"
        self.backup_dir.mkdir(parents=True, exist_ok=True)

        invalid_data = dict(original_data)
        invalid_data["rules"] = []

        invalid_path.write_text(
            json.dumps(invalid_data, indent=2),
            encoding="utf-8",
        )

        with self.assertRaises(FileBackupError):
            self.manager.restore_backup(invalid_path)

        self.assertEqual(self.read_rules(), original_data)


if __name__ == "__main__":
    unittest.main()
