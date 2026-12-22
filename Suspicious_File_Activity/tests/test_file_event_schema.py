import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


class FileEventSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project_root = Path(__file__).resolve().parents[1]
        schema_path = project_root / "schemas" / "file_event.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(
            schema,
            format_checker=FormatChecker()
        )

    def valid_event(self):
        return {
            "event_id": "FILE-EVT-000001",
            "timestamp": "2026-12-20T00:00:00Z",
            "event_type": "file_modified",
            "operation": "modify",
            "file_path": "/etc/passwd",
            "process_name": "apt",
            "process_pid": 1234,
            "user_name": "root",
            "user_id": 0,
            "evidence": ["File content changed"]
        }

    def test_valid_event(self):
        self.assertTrue(self.validator.is_valid(self.valid_event()))

    def test_invalid_event_id(self):
        event = self.valid_event()
        event["event_id"] = "INVALID-ID"
        self.assertFalse(self.validator.is_valid(event))

    def test_invalid_timestamp(self):
        event = self.valid_event()
        event["timestamp"] = "not-a-date"
        self.assertFalse(self.validator.is_valid(event))

    def test_unsupported_event_type(self):
        event = self.valid_event()
        event["event_type"] = "unknown_event"
        self.assertFalse(self.validator.is_valid(event))

    def test_operation_mismatch(self):
        event = self.valid_event()
        event["operation"] = "delete"
        self.assertFalse(self.validator.is_valid(event))

    def test_non_absolute_file_path(self):
        event = self.valid_event()
        event["file_path"] = "etc/passwd"
        self.assertFalse(self.validator.is_valid(event))

    def test_invalid_hash(self):
        event = self.valid_event()
        event["new_hash"] = "invalid-hash"
        self.assertFalse(self.validator.is_valid(event))

    def test_invalid_permissions(self):
        event = self.valid_event()
        event["new_permissions"] = "9999"
        self.assertFalse(self.validator.is_valid(event))

    def test_unexpected_field(self):
        event = self.valid_event()
        event["unexpected"] = "value"
        self.assertFalse(self.validator.is_valid(event))


if __name__ == "__main__":
    unittest.main()
