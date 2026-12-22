import json
import unittest
from pathlib import Path
from datetime import datetime, timezone

from core.authorized_scanner_loader import AuthorizedScannerLoader
from core.authorized_scanner import AuthorizedScanner

from core.network_behavior_analyzer import (
    NetworkBehaviorAnalyzer,
    NetworkBehaviorAnalyzerError,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class NetworkBehaviorAnalyzerTests(unittest.TestCase):

    def setUp(self):
        fixed_test_time = datetime(
            2026, 12, 7, 12, 0, 0,
            tzinfo=timezone.utc,
        )

        authorizations = AuthorizedScannerLoader().load_all(
            now=fixed_test_time
        )

        scanner = AuthorizedScanner(authorizations)

        self.analyzer = NetworkBehaviorAnalyzer(
            authorized_scanner=scanner
        )

    def load_scenario(self, relative_path):
        path = PROJECT_ROOT / relative_path
        return json.loads(path.read_text(encoding="utf-8"))

    def test_suspicious_beaconing_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/suspicious_beaconing.json"
        )
        result = self.analyzer.analyze(scenario["events"])

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["rule_id"], "NET-003")

    def test_periodic_health_checks_are_allowlisted(self):
        scenario = self.load_scenario(
            "data/scenarios/benign/periodic_health_checks.json"
        )
        result = self.analyzer.analyze(scenario["events"])

        self.assertEqual(result["findings"], [])

    def test_below_minimum_connections_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/suspicious_beaconing.json"
        )
        result = self.analyzer.analyze(scenario["events"][:4])

        self.assertEqual(result["findings"], [])

    def test_irregular_intervals_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/suspicious_beaconing.json"
        )
        events = [dict(event) for event in scenario["events"]]
        events[-1]["timestamp"] = "2026-12-07T03:05:00Z"

        result = self.analyzer.analyze(events)

        self.assertEqual(result["findings"], [])

    def test_inbound_connections_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/suspicious_beaconing.json"
        )
        events = [dict(event) for event in scenario["events"]]

        for event in events:
            event["direction"] = "inbound"

        result = self.analyzer.analyze(events)

        self.assertEqual(result["findings"], [])

    def test_failed_connections_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/suspicious_beaconing.json"
        )
        events = [dict(event) for event in scenario["events"]]

        for event in events:
            event["connection_status"] = "failed"

        result = self.analyzer.analyze(events)

        self.assertEqual(result["findings"], [])

    def test_invalid_events_argument_rejected(self):
        with self.assertRaises(NetworkBehaviorAnalyzerError):
            self.analyzer.analyze("invalid")

    def test_non_dictionary_event_rejected(self):
        with self.assertRaises(NetworkBehaviorAnalyzerError):
            self.analyzer.analyze([None])

    def test_authorized_admin_scan_is_suppressed(self):
        scenario = self.load_scenario(
            "data/scenarios/benign/authorized_admin_scan.json"
        )
        result = self.analyzer.analyze(scenario["events"])

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]
        self.assertEqual(scanning, [])

    def test_network_port_scanning_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/network_scan_ports.json"
        )
        result = self.analyzer.analyze(scenario["events"])

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]

        self.assertEqual(len(scanning), 1)
        self.assertTrue(scanning[0]["port_threshold_met"])
        self.assertEqual(
            len(scanning[0]["unique_destination_ports"]), 10
        )

    def test_network_destination_scanning_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/network_scan_destinations.json"
        )
        result = self.analyzer.analyze(scenario["events"])

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]

        self.assertEqual(len(scanning), 1)
        self.assertTrue(scanning[0]["destination_threshold_met"])
        self.assertEqual(scanning[0]["unique_destination_count"], 5)

    def test_below_scanning_threshold_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/network_scan_ports.json"
        )
        result = self.analyzer.analyze(scenario["events"][:9])

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]
        self.assertEqual(scanning, [])

    def test_inbound_scan_events_not_detected(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/network_scan_ports.json"
        )
        events = [dict(event) for event in scenario["events"]]

        for event in events:
            event["direction"] = "inbound"

        result = self.analyzer.analyze(events)

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]
        self.assertEqual(scanning, [])

    def test_scan_events_outside_authorized_scope_remain_detectable(self):
        scenario = self.load_scenario(
            "data/scenarios/benign/authorized_admin_scan.json"
        )
        events = [dict(event) for event in scenario["events"]]

        for event in events:
            event["destination_ip"] = "198.51.100.101"

        result = self.analyzer.analyze(events)

        scanning = [
            f for f in result["findings"]
            if f["rule_id"] == "NET-004"
        ]
        self.assertEqual(len(scanning), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
