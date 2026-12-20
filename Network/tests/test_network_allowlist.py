import unittest

from core.network_allowlist import NetworkAllowlist


class NetworkAllowlistTests(unittest.TestCase):

    def setUp(self):
        self.exception = {
            "exception_id": "ALLOW-HEALTH-CHECK-001",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.30",
            "destination_port": 8443,
            "protocol": "TCP",
            "process_name": "health-check",
            "reason": "Synthetic legitimate health check",
            "status": "active",
        }

        self.event = {
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.30",
            "destination_port": 8443,
            "protocol": "TCP",
            "process_name": "health-check",
        }

        self.allowlist = NetworkAllowlist([self.exception])

    def test_exact_match_is_allowed(self):
        self.assertTrue(self.allowlist.is_allowed(self.event))

    def test_different_source_ip_is_not_allowed(self):
        event = {**self.event, "source_ip": "192.0.2.11"}
        self.assertFalse(self.allowlist.is_allowed(event))

    def test_different_destination_ip_is_not_allowed(self):
        event = {**self.event, "destination_ip": "198.51.100.31"}
        self.assertFalse(self.allowlist.is_allowed(event))

    def test_different_destination_port_is_not_allowed(self):
        event = {**self.event, "destination_port": 443}
        self.assertFalse(self.allowlist.is_allowed(event))

    def test_different_protocol_is_not_allowed(self):
        event = {**self.event, "protocol": "UDP"}
        self.assertFalse(self.allowlist.is_allowed(event))

    def test_different_process_is_not_allowed(self):
        event = {**self.event, "process_name": "unknown-client"}
        self.assertFalse(self.allowlist.is_allowed(event))

    def test_inactive_exception_is_ignored(self):
        exception = {**self.exception, "status": "inactive"}
        allowlist = NetworkAllowlist([exception])

        self.assertFalse(allowlist.is_allowed(self.event))

    def test_matching_exception_is_returned(self):
        result = self.allowlist.get_matching_exception(self.event)

        self.assertIsNotNone(result)
        self.assertEqual(
            result["exception_id"],
            "ALLOW-HEALTH-CHECK-001",
        )

    def test_no_matching_exception_returns_none(self):
        event = {**self.event, "destination_port": 443}

        self.assertIsNone(
            self.allowlist.get_matching_exception(event)
        )

    def test_non_dictionary_event_is_rejected(self):
        with self.assertRaises(ValueError):
            self.allowlist.is_allowed(None)

    def test_non_list_exceptions_are_rejected(self):
        with self.assertRaises(ValueError):
            NetworkAllowlist(None)

    def test_non_dictionary_exception_is_rejected(self):
        with self.assertRaises(ValueError):
            NetworkAllowlist(["invalid"])


if __name__ == "__main__":
    unittest.main()
