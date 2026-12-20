import json
import tempfile
import unittest
from pathlib import Path

from core.file_rule_loader import (
    FileRuleLoader,
    FileRuleLoadError
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FileRuleLoaderTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp_dir.name)

        self.schema_path = self.temp_path / "file_rule.schema.json"
        self.rules_path = self.temp_path / "file_rules.json"

        self.schema_path.write_text(
            (PROJECT_ROOT / "schemas/file_rule.schema.json").read_text(),
            encoding="utf-8"
        )

        self.original_data = json.loads(
            (PROJECT_ROOT / "rules/file_rules.json").read_text()
        )

        self.write_rules(self.original_data)

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_rules(self, data):
        self.rules_path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8"
        )

    def make_loader(self):
        return FileRuleLoader(
            rules_path=self.rules_path,
            schema_path=self.schema_path
        )

    def test_load_valid_rules(self):
        loader = self.make_loader()

        enabled = loader.load_all()

        self.assertEqual(len(enabled), 7)
        self.assertEqual(len(loader.load_all_including_disabled()), 7)

    def test_disabled_rule_is_not_returned(self):
        data = self.original_data.copy()
        data["rules"] = [dict(rule) for rule in self.original_data["rules"]]
        data["rules"][0]["enabled"] = False

        self.write_rules(data)
        loader = self.make_loader()

        enabled = loader.load_all()

        self.assertEqual(len(enabled), 6)
        self.assertEqual(loader.get_rule_counts()["disabled"], 1)

    def test_duplicate_rule_id_is_rejected(self):
        data = json.loads(json.dumps(self.original_data))
        data["rules"][1]["rule_id"] = data["rules"][0]["rule_id"]
        self.write_rules(data)

        with self.assertRaises(FileRuleLoadError):
            self.make_loader().load_all()

    def test_invalid_rule_is_rejected(self):
        data = json.loads(json.dumps(self.original_data))
        data["rules"][0]["severity"] = "unknown"
        self.write_rules(data)

        with self.assertRaises(FileRuleLoadError):
            self.make_loader().load_all()

    def test_invalid_json_is_rejected(self):
        self.rules_path.write_text(
            '{"version": ',
            encoding="utf-8"
        )

        with self.assertRaises(FileRuleLoadError):
            self.make_loader().load_all()

    def test_invalid_root_structure_is_rejected(self):
        data = json.loads(json.dumps(self.original_data))
        data["unexpected"] = True
        self.write_rules(data)

        with self.assertRaises(FileRuleLoadError):
            self.make_loader().load_all()


if __name__ == "__main__":
    unittest.main()
