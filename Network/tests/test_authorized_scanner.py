import unittest

from core.authorized_scanner import AuthorizedScanner


class AuthorizedScannerTests(unittest.TestCase):

    def setUp(self):
        self.authorization = {
            "authorization_id": "SCAN-AUTH-001",
            "source_ip": "192.0.2.50",
            "process_name": "admin-scanner",
            "destination_cidrs": ["198.51.100.100/32"],
            "protocols": ["TCP"],
            "status": "active"
        }

        self.event = {
            "source_ip": "192.0.2.50",
            "destination_ip": "198.51.100.100",
            "destination_port": 443,
            "protocol": "TCP",
            "process_name": "admin-scanner"
        }

        self.matcher = AuthorizedScanner([self.authorization])

    def test_exact_authorization_match(self):
        self.assertTrue(self.matcher.is_authorized(self.event))

    def test_wrong_source_ip_rejected(self):
        event = dict(self.event)
        event["source_ip"] = "192.0.2.51"
        self.assertFalse(self.matcher.is_authorized(event))

    def test_wrong_process_rejected(self):
        event = dict(self.event)
        event["process_name"] = "unknown-client"
        self.assertFalse(self.matcher.is_authorized(event))

    def test_wrong_protocol_rejected(self):
        event = dict(self.event)
        event["protocol"] = "UDP"
        self.assertFalse(self.matcher.is_authorized(event))

    def test_destination_outside_scope_rejected(self):
        event = dict(self.event)
        event["destination_ip"] = "198.51.100.101"
        self.assertFalse(self.matcher.is_authorized(event))

    def test_inactive_authorization_ignored(self):
        authorization = dict(self.authorization)
        authorization["status"] = "inactive"

        matcher = AuthorizedScanner([authorization])
        self.assertFalse(matcher.is_authorized(self.event))

    def test_matching_authorization_returned(self):
        result = self.matcher.get_matching_authorization(self.event)
        self.assertEqual(
            result["authorization_id"],
            "SCAN-AUTH-001"
        )

    def test_no_matching_authorization_returns_none(self):
        event = dict(self.event)
        event["destination_ip"] = "198.51.100.101"

        self.assertIsNone(
            self.matcher.get_matching_authorization(event)
        )

    def test_invalid_event_rejected(self):
        with self.assertRaises(ValueError):
            self.matcher.is_authorized(None)

    def test_invalid_authorizations_argument_rejected(self):
        with self.assertRaises(ValueError):
            AuthorizedScanner("invalid")

    def test_invalid_authorization_item_rejected(self):
        with self.assertRaises(ValueError):
            AuthorizedScanner(["invalid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
