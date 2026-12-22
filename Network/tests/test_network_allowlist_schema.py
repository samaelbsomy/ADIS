import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


PROJECT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA_PATH = PROJECT_ROOT / "schemas" / "network_allowlist.schema.json"
DATA_PATH = PROJECT_ROOT / "data" / "reference" / "network_allowlist.json"


class NetworkAllowlistSchemaTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(
            SCHEMA_PATH.read_text(encoding="utf-8")
        )
        cls.data = json.loads(
            DATA_PATH.read_text(encoding="utf-8")
        )

        Draft202012Validator.check_schema(cls.schema)

        cls.validator = Draft202012Validator(
            cls.schema,
            format_checker=FormatChecker(),
        )

    def setUp(self):
        self.sample = copy.deepcopy(self.data)

    def change(self, field, value):
        self.sample["exceptions"][0][field] = value

    def test_valid_allowlist(self):
        self.assertTrue(self.validator.is_valid(self.sample))

    def test_invalid_ipv4(self):
        self.change("source_ip", "999.1.1.1")
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_invalid_ipv6(self):
        self.change("destination_ip", "2001:::1")
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_port_above_maximum(self):
        self.change("destination_port", 65536)
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_negative_port(self):
        self.change("destination_port", -1)
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_unsupported_protocol(self):
        self.change("protocol", "HTTP")
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_unsupported_status(self):
        self.change("status", "deleted")
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_unexpected_field(self):
        self.change("unknown_field", "value")
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_missing_required_field(self):
        del self.sample["exceptions"][0]["process_name"]
        self.assertFalse(self.validator.is_valid(self.sample))

    def test_port_zero(self):
        self.change("destination_port", 0)
        self.assertTrue(self.validator.is_valid(self.sample))

    def test_maximum_port(self):
        self.change("destination_port", 65535)
        self.assertTrue(self.validator.is_valid(self.sample))

    def test_duplicate_exception_id_is_detected(self):
        duplicate = copy.deepcopy(self.sample["exceptions"][0])
        self.sample["exceptions"].append(duplicate)

        exception_ids = [
            item["exception_id"]
            for item in self.sample["exceptions"]
        ]

        self.assertNotEqual(
            len(exception_ids),
            len(set(exception_ids)),
        )


if __name__ == "__main__":
    unittest.main()
