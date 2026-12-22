import json
import tempfile
import unittest
from pathlib import Path

from core.network_allowlist_loader import (
    NetworkAllowlistLoader,
    NetworkAllowlistLoadError,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class NetworkAllowlistLoaderTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        (self.root / "schemas").mkdir()
        (self.root / "data" / "reference").mkdir(parents=True)

        for source, target in (
            (
                PROJECT_ROOT / "schemas" / "network_allowlist.schema.json",
                self.root / "schemas" / "network_allowlist.schema.json",
            ),
            (
                PROJECT_ROOT / "data" / "reference" / "network_allowlist.json",
                self.root / "data" / "reference" / "network_allowlist.json",
            ),
        ):
            target.write_text(
                source.read_text(encoding="utf-8"),
                encoding="utf-8",
            )

        self.data_path = (
            self.root / "data" / "reference" / "network_allowlist.json"
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def load_data(self):
        return json.loads(self.data_path.read_text(encoding="utf-8"))

    def save_data(self, data):
        self.data_path.write_text(
            json.dumps(data),
            encoding="utf-8",
        )

    def test_load_active_exceptions(self):
        exceptions = NetworkAllowlistLoader(self.root).load_all()
        self.assertEqual(len(exceptions), 1)
        self.assertEqual(
            exceptions[0]["exception_id"],
            "ALLOW-HEALTH-CHECK-001",
        )

    def test_inactive_exception_is_not_returned(self):
        data = self.load_data()
        data["exceptions"][0]["status"] = "inactive"
        self.save_data(data)

        exceptions = NetworkAllowlistLoader(self.root).load_all()
        self.assertEqual(exceptions, [])

    def test_duplicate_exception_id_is_rejected(self):
        data = self.load_data()
        data["exceptions"].append(data["exceptions"][0])
        self.save_data(data)

        with self.assertRaisesRegex(
            NetworkAllowlistLoadError,
            "Duplicate exception_id",
        ):
            NetworkAllowlistLoader(self.root).load_all()

    def test_invalid_ip_is_rejected(self):
        data = self.load_data()
        data["exceptions"][0]["source_ip"] = "999.1.1.1"
        self.save_data(data)

        with self.assertRaises(NetworkAllowlistLoadError):
            NetworkAllowlistLoader(self.root).load_all()

    def test_missing_required_field_is_rejected(self):
        data = self.load_data()
        del data["exceptions"][0]["process_name"]
        self.save_data(data)

        with self.assertRaises(NetworkAllowlistLoadError):
            NetworkAllowlistLoader(self.root).load_all()

    def test_missing_allowlist_file_is_rejected(self):
        self.data_path.unlink()

        with self.assertRaises(NetworkAllowlistLoadError):
            NetworkAllowlistLoader(self.root).load_all()


if __name__ == "__main__":
    unittest.main()
