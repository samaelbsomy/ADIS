import json
import shutil
import tempfile
import unittest
from pathlib import Path

from core.network_backup_manager import (
    NetworkBackupManager,
    NetworkBackupError,
)


class NetworkBackupManagerTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_root = Path(self.temp_dir.name)

        source_root = Path(__file__).resolve().parents[1]

        for directory in ("rules", "schemas"):
            shutil.copytree(
                source_root / directory,
                self.project_root / directory,
            )

        shutil.copytree(
            source_root / "data" / "reference",
            self.project_root / "data" / "reference",
        )

        self.manager = NetworkBackupManager(
            project_root=self.project_root
        )

        self.original_content = (
            self.manager.rules_path.read_text(encoding="utf-8")
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_create_backup_preserves_current_rules(self):
        backup = self.manager.create_backup()

        self.assertTrue(backup.is_file())
        self.assertEqual(
            backup.read_text(encoding="utf-8"),
            self.original_content,
        )

    def test_restore_valid_backup(self):
        backup = self.manager.create_backup()

        changed_data = json.loads(self.original_content)
        changed_data["description"] = "Temporary changed rules"

        self.manager.rules_path.write_text(
            json.dumps(changed_data, indent=2),
            encoding="utf-8",
        )

        restored_path = self.manager.restore_backup(backup)

        self.assertEqual(restored_path, self.manager.rules_path)
        self.assertEqual(
            self.manager.rules_path.read_text(encoding="utf-8"),
            self.original_content,
        )

        backups = list(self.manager.backup_dir.glob("network_rules_*.json"))
        self.assertGreaterEqual(len(backups), 2)

    def test_invalid_backup_is_rejected_without_changing_rules(self):
        invalid_backup = self.project_root / "invalid_backup.json"
        invalid_backup.write_text(
            '{"version": "1.0", "description": "invalid", "rules": []}',
            encoding="utf-8",
        )

        before = self.manager.rules_path.read_text(encoding="utf-8")

        with self.assertRaises(NetworkBackupError):
            self.manager.restore_backup(invalid_backup)

        after = self.manager.rules_path.read_text(encoding="utf-8")
        self.assertEqual(after, before)

    def test_missing_backup_is_rejected(self):
        missing_backup = self.project_root / "missing.json"

        with self.assertRaises(NetworkBackupError):
            self.manager.restore_backup(missing_backup)

        self.assertEqual(
            self.manager.rules_path.read_text(encoding="utf-8"),
            self.original_content,
        )


if __name__ == "__main__":
    unittest.main()
