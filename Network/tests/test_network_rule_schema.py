import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_ROOT / "schemas" / "network_rule.schema.json"


def load_validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)

    return Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )


def valid_rule():
    return {
        "rule_id": "NET-001",
        "name": "Known Malicious IP",
        "description": "Detects connections to a known malicious IP",
        "version": "1.0.0",
        "threat_category": "known_malicious_ip",
        "severity": "high",
        "enabled": True,
        "conditions": {
            "indicator_ref": {
                "indicator_id": "IOC-IP-001",
                "indicator_type": "ipv4"
            }
        },
        "evidence": [
            "Destination IP matches an active synthetic IOC"
        ],
        "source": "synthetic_test_data",
        "status": "active"
    }


class NetworkRuleSchemaTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.validator = load_validator()

    def assert_valid_rule(self, rule):
        errors = list(self.validator.iter_errors(rule))
        self.assertEqual(errors, [])

    def assert_invalid_rule(self, rule):
        errors = list(self.validator.iter_errors(rule))
        self.assertNotEqual(errors, [])

    def test_valid_rule(self):
        self.assert_valid_rule(valid_rule())

    def test_missing_required_field(self):
        rule = valid_rule()
        del rule["severity"]
        self.assert_invalid_rule(rule)

    def test_invalid_rule_id(self):
        rule = valid_rule()
        rule["rule_id"] = "RULE-001"
        self.assert_invalid_rule(rule)

    def test_invalid_version(self):
        rule = valid_rule()
        rule["version"] = "1.0"
        self.assert_invalid_rule(rule)

    def test_unknown_threat_category(self):
        rule = valid_rule()
        rule["threat_category"] = "unknown_threat"
        self.assert_invalid_rule(rule)

    def test_invalid_severity(self):
        rule = valid_rule()
        rule["severity"] = "extreme"
        self.assert_invalid_rule(rule)

    def test_non_boolean_enabled(self):
        rule = valid_rule()
        rule["enabled"] = "true"
        self.assert_invalid_rule(rule)

    def test_empty_conditions(self):
        rule = valid_rule()
        rule["conditions"] = {}
        self.assert_invalid_rule(rule)

    def test_empty_evidence(self):
        rule = valid_rule()
        rule["evidence"] = []
        self.assert_invalid_rule(rule)

    def test_non_string_evidence(self):
        rule = valid_rule()
        rule["evidence"] = [123]
        self.assert_invalid_rule(rule)

    def test_invalid_status(self):
        rule = valid_rule()
        rule["status"] = "deleted"
        self.assert_invalid_rule(rule)

    def test_unexpected_rule_property(self):
        rule = valid_rule()
        rule["unexpected"] = "value"
        self.assert_invalid_rule(rule)

    def test_invalid_condition_field(self):
        rule = valid_rule()
        rule["conditions"]["match"] = {"unknown_field": "value"}
        self.assert_invalid_rule(rule)

    def test_invalid_destination_ip(self):
        rule = valid_rule()
        rule["conditions"] = {
            "match": {"destination_ip": "999.999.999.999"}
        }
        rule["threat_category"] = "suspicious_outbound_connection"
        rule["conditions"]["match"]["direction"] = "outbound"
        rule["conditions"]["match"]["destination_port"] = 443
        self.assert_invalid_rule(rule)

    def test_empty_match_conditions(self):
        rule = valid_rule()
        rule["threat_category"] = "suspicious_outbound_connection"
        rule["conditions"] = {"match": {}}
        self.assert_invalid_rule(rule)

    def test_empty_behavior_conditions(self):
        rule = valid_rule()
        rule["threat_category"] = "suspicious_beaconing"
        rule["conditions"] = {"behavior": {}}
        self.assert_invalid_rule(rule)

    def test_valid_beaconing_behavior(self):
        rule = valid_rule()
        rule["threat_category"] = "suspicious_beaconing"
        rule["conditions"] = {
            "behavior": {
                "window_seconds": 300,
                "min_connections": 5,
                "max_interval_deviation_percent": 10
            }
        }
        self.assert_valid_rule(rule)

    def test_invalid_behavior_threshold(self):
        rule = valid_rule()
        rule["threat_category"] = "suspicious_beaconing"
        rule["conditions"] = {
            "behavior": {
                "window_seconds": 60,
                "min_connections": 1
            }
        }
        self.assert_invalid_rule(rule)

    def test_valid_scanning_behavior(self):
        rule = valid_rule()
        rule["threat_category"] = "network_scanning"
        rule["conditions"] = {
            "behavior": {
                "window_seconds": 60,
                "min_unique_ports": 10,
                "min_unique_destinations": 5
            }
        }
        self.assert_valid_rule(rule)

    def test_category_condition_mappings(self):
        cases = [
            (
                "known_malicious_ip",
                {"indicator_ref": {
                    "indicator_id": "IOC-IP-001",
                    "indicator_type": "ipv4"
                }},
                True
            ),
            (
                "known_malicious_ip",
                {"indicator_ref": {
                    "indicator_id": "IOC-IP-002",
                    "indicator_type": "ipv6"
                }},
                True
            ),
            (
                "known_malicious_ip",
                {"indicator_ref": {
                    "indicator_id": "IOC-DOMAIN-001",
                    "indicator_type": "domain"
                }},
                False
            ),
            (
                "known_malicious_domain",
                {"indicator_ref": {
                    "indicator_id": "IOC-DOMAIN-001",
                    "indicator_type": "domain"
                }},
                True
            ),
            (
                "known_malicious_domain",
                {"indicator_ref": {
                    "indicator_id": "IOC-IP-001",
                    "indicator_type": "ipv4"
                }},
                False
            ),
            (
                "suspicious_beaconing",
                {"behavior": {
                    "window_seconds": 300,
                    "min_connections": 5
                }},
                True
            ),
            (
                "suspicious_beaconing",
                {"behavior": {"window_seconds": 300}},
                False
            ),
            (
                "network_scanning",
                {"behavior": {
                    "window_seconds": 60,
                    "min_unique_ports": 10
                }},
                True
            ),
            (
                "network_scanning",
                {"behavior": {"window_seconds": 60}},
                False
            ),
            (
                "suspicious_outbound_connection",
                {"match": {
                    "direction": "outbound",
                    "destination_port": 8443
                }},
                True
            ),
            (
                "suspicious_outbound_connection",
                {"match": {
                    "direction": "inbound",
                    "destination_port": 8443
                }},
                False
            ),
            (
                "known_malicious_network_indicator",
                {"indicator_ref": {
                    "indicator_id": "IOC-IP-001",
                    "indicator_type": "ipv4"
                }},
                True
            ),
            (
                "known_malicious_network_indicator",
                {"indicator_ref": {
                    "indicator_id": "IOC-DOMAIN-001",
                    "indicator_type": "domain"
                }},
                True
            ),
            (
                "known_malicious_network_indicator",
                {"indicator_ref": {
                    "indicator_id": "IOC-IPV6-001",
                    "indicator_type": "ipv6"
                }},
                True
            ),
            (
                "known_malicious_network_indicator",
                {"indicator_ref": {
                    "indicator_id": "IOC-001",
                    "indicator_type": "unsupported"
                }},
                False
            ),
        ]

        for category, conditions, expected_valid in cases:
            with self.subTest(category=category, conditions=conditions):
                rule = valid_rule()
                rule["threat_category"] = category
                rule["conditions"] = conditions

                if expected_valid:
                    self.assert_valid_rule(rule)
                else:
                    self.assert_invalid_rule(rule)

    def test_invalid_indicator_reference_structure(self):
        cases = [
            {"indicator_id": "IOC-IP-001"},
            {"indicator_type": "ipv4"},
            {
                "indicator_id": "",
                "indicator_type": "ipv4"
            },
            {
                "indicator_id": "IOC-IP-001",
                "indicator_type": "mac"
            },
            {
                "indicator_id": "IOC-IP-001",
                "indicator_type": "ipv4",
                "unexpected": "value"
            },
        ]

        for indicator_ref in cases:
            with self.subTest(indicator_ref=indicator_ref):
                rule = valid_rule()
                rule["conditions"] = {
                    "indicator_ref": indicator_ref
                }
                self.assert_invalid_rule(rule)

    def test_reject_mixed_condition_types(self):
        cases = [
            (
                "known_malicious_ip",
                {
                    "indicator_ref": {
                        "indicator_id": "IOC-IP-001",
                        "indicator_type": "ipv4"
                    },
                    "match": {"destination_ip": "203.0.113.77"}
                }
            ),
            (
                "known_malicious_domain",
                {
                    "indicator_ref": {
                        "indicator_id": "IOC-DOMAIN-001",
                        "indicator_type": "domain"
                    },
                    "behavior": {"window_seconds": 60}
                }
            ),
            (
                "suspicious_beaconing",
                {
                    "behavior": {
                        "window_seconds": 60,
                        "min_connections": 5
                    },
                    "match": {"destination_ip": "203.0.113.77"}
                }
            ),
            (
                "network_scanning",
                {
                    "behavior": {
                        "window_seconds": 60,
                        "min_unique_ports": 5
                    },
                    "match": {"destination_ip": "203.0.113.77"}
                }
            ),
            (
                "suspicious_outbound_connection",
                {
                    "match": {
                        "direction": "outbound",
                        "destination_port": 8443
                    },
                    "behavior": {"window_seconds": 60}
                }
            ),
            (
                "known_malicious_network_indicator",
                {
                    "indicator_ref": {
                        "indicator_id": "IOC-IP-001",
                        "indicator_type": "ipv4"
                    },
                    "match": {"destination_ip": "203.0.113.77"}
                }
            ),
        ]

        for category, conditions in cases:
            with self.subTest(category=category):
                rule = valid_rule()
                rule["threat_category"] = category
                rule["conditions"] = conditions
                self.assert_invalid_rule(rule)


if __name__ == "__main__":
    unittest.main(verbosity=2)
