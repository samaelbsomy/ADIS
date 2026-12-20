import copy
import unittest

from core.network_matcher import NetworkMatcher
from core.network_rule_loader import NetworkRuleLoader


class NetworkMatcherTests(unittest.TestCase):

    def setUp(self):
        loader = NetworkRuleLoader()
        self.rules = loader.load_all()
        self.ioc_index = loader._load_ioc_index()

        self.matcher = NetworkMatcher(
            self.rules,
            self.ioc_index,
        )

    def test_match_destination_ip(self):
        event = {
            "source_ip": "192.0.2.10",
            "destination_ip": "203.0.113.77",
        }

        matches = self.matcher.match_event(event)

        self.assertEqual(
            {match["rule_id"] for match in matches},
            {"NET-001"},
        )

        self.assertTrue(
            all(
                match["matched_field"] == "destination_ip"
                for match in matches
            )
        )

    def test_match_source_ip(self):
        event = {
            "source_ip": "203.0.113.77",
            "destination_ip": "198.51.100.10",
        }

        matches = self.matcher.match_event(event)

        self.assertEqual(
            {match["rule_id"] for match in matches},
            {"NET-001"},
        )

        self.assertTrue(
            all(
                match["matched_field"] == "source_ip"
                for match in matches
            )
        )

    def test_match_domain_case_insensitively(self):
        event = {
            "domain": "SUSPICIOUS-UPDATE.EXAMPLE.TEST."
        }

        matches = self.matcher.match_event(event)

        self.assertEqual(
            [match["rule_id"] for match in matches],
            ["NET-002"],
        )

    def test_unmatched_event_returns_empty_list(self):
        event = {
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.30",
            "domain": "updates.example.test",
        }

        self.assertEqual(
            self.matcher.match_event(event),
            [],
        )

    def test_disabled_rule_is_ignored(self):
        rules = copy.deepcopy(self.rules)

        for rule in rules:
            if rule["rule_id"] == "NET-001":
                rule["enabled"] = False

        matcher = NetworkMatcher(rules, self.ioc_index)

        matches = matcher.match_event({
            "destination_ip": "203.0.113.77"
        })

        self.assertEqual(
            {match["rule_id"] for match in matches},
            set(),
        )

    def test_inactive_ioc_is_ignored(self):
        ioc_index = copy.deepcopy(self.ioc_index)
        ioc_index["IOC-IP-001"]["status"] = "inactive"

        matcher = NetworkMatcher(self.rules, ioc_index)

        matches = matcher.match_event({
            "destination_ip": "203.0.113.77"
        })

        self.assertNotIn(
            "NET-001",
            {match["rule_id"] for match in matches},
        )

        self.assertNotIn(
            "NET-006",
            {match["rule_id"] for match in matches},
        )

    def test_non_dictionary_event_is_rejected(self):
        with self.assertRaises(ValueError):
            self.matcher.match_event("invalid event")


if __name__ == "__main__":
    unittest.main()
