import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_ROOT / "schemas" / "authorized_scanners.schema.json"
DATA_PATH = PROJECT_ROOT / "data" / "reference" / "authorized_scanners.json"


class AuthorizedScannerSchemaTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(
            cls.schema,
            format_checker=FormatChecker()
        )

    def assert_invalid(self, data):
        self.assertTrue(list(self.validator.iter_errors(data)))

    def test_valid_authorization(self):
        self.assertEqual(
            list(self.validator.iter_errors(self.data)),
            []
        )

    def test_invalid_source_ip(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["source_ip"] = "999.999.999.999"
        self.assert_invalid(data)

    def test_invalid_protocol(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["protocols"] = ["INVALID"]
        self.assert_invalid(data)

    def test_invalid_status(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["status"] = "unknown"
        self.assert_invalid(data)

    def test_empty_destination_cidrs(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["destination_cidrs"] = []
        self.assert_invalid(data)

    def test_missing_required_field(self):
        data = copy.deepcopy(self.data)
        del data["authorizations"][0]["process_name"]
        self.assert_invalid(data)

    def test_unexpected_authorization_field(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["unexpected"] = "value"
        self.assert_invalid(data)

    def test_invalid_datetime(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["valid_from"] = "not-a-date"
        self.assert_invalid(data)

    def test_invalid_cidr_shape(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["destination_cidrs"] = ["198.51.100.100"]
        self.assert_invalid(data)

    def test_duplicate_protocol(self):
        data = copy.deepcopy(self.data)
        data["authorizations"][0]["protocols"] = ["TCP", "TCP"]
        self.assert_invalid(data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
