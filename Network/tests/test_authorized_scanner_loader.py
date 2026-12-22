import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from core.authorized_scanner_loader import (
    AuthorizedScannerLoader,
    AuthorizedScannerLoadError,
)


class AuthorizedScannerLoaderTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        (self.root / "schemas").mkdir()
        (self.root / "data" / "reference").mkdir(parents=True)

        source_root = Path(__file__).resolve().parents[1]

        schema = json.loads(
            (source_root / "schemas" /
             "authorized_scanners.schema.json").read_text(encoding="utf-8")
        )

        self.schema_path = (
            self.root / "schemas" / "authorized_scanners.schema.json"
        )
        self.schema_path.write_text(json.dumps(schema), encoding="utf-8")

        self.data_path = (
            self.root / "data" / "reference" /
            "authorized_scanners.json"
        )

        self.authorization = {
            "authorization_id": "SCAN-AUTH-001",
            "source_ip": "192.0.2.50",
            "process_name": "admin-scanner",
            "destination_cidrs": ["198.51.100.100/32"],
            "protocols": ["TCP"],
            "valid_from": "2026-12-07T00:00:00Z",
            "valid_until": "2026-12-08T00:00:00Z",
            "reason": "Test authorization",
            "status": "active"
        }

        self.now = datetime(
            2026, 12, 7, 5, 0, tzinfo=timezone.utc
        )

        self.write_data([self.authorization])

        self.loader = AuthorizedScannerLoader(
            project_root=self.root
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_data(self, authorizations):
        data = {
            "version": "1.0",
            "description": "Loader test data",
            "authorizations": authorizations
        }

        self.data_path.write_text(
            json.dumps(data),
            encoding="utf-8"
        )

    def test_load_active_authorization(self):
        result = self.loader.load_all(now=self.now)
        self.assertEqual(len(result), 1)

    def test_invalid_cidr_rejected(self):
        authorization = dict(self.authorization)
        authorization["destination_cidrs"] = [
            "999.999.999.999/99"
        ]
        self.write_data([authorization])

        with self.assertRaises(AuthorizedScannerLoadError):
            self.loader.load_all(now=self.now)

    def test_reversed_validity_period_rejected(self):
        authorization = dict(self.authorization)
        authorization["valid_from"] = "2026-12-08T00:00:00Z"
        authorization["valid_until"] = "2026-12-07T00:00:00Z"
        self.write_data([authorization])

        with self.assertRaises(AuthorizedScannerLoadError):
            self.loader.load_all(now=self.now)

    def test_duplicate_authorization_id_rejected(self):
        self.write_data([
            self.authorization,
            dict(self.authorization)
        ])

        with self.assertRaises(AuthorizedScannerLoadError):
            self.loader.load_all(now=self.now)

    def test_inactive_authorization_ignored(self):
        authorization = dict(self.authorization)
        authorization["status"] = "inactive"
        self.write_data([authorization])

        self.assertEqual(
            self.loader.load_all(now=self.now),
            []
        )

    def test_expired_authorization_ignored(self):
        authorization = dict(self.authorization)
        authorization["valid_until"] = "2026-12-07T04:00:00Z"
        self.write_data([authorization])

        self.assertEqual(
            self.loader.load_all(now=self.now),
            []
        )

    def test_future_authorization_ignored(self):
        authorization = dict(self.authorization)
        authorization["valid_from"] = "2026-12-07T06:00:00Z"
        self.write_data([authorization])

        self.assertEqual(
            self.loader.load_all(now=self.now),
            []
        )

    def test_naive_current_time_rejected(self):
        naive_time = datetime(2026, 12, 7, 5, 0)

        with self.assertRaises(AuthorizedScannerLoadError):
            self.loader.load_all(now=naive_time)


if __name__ == "__main__":
    unittest.main(verbosity=2)
