import copy
import unittest

from core.network_rule_loader import (
    NetworkRuleLoader,
    NetworkRuleLoadError,
)


class NetworkRuleLoaderTests(unittest.TestCase):

    def setUp(self):
        self.loader = NetworkRuleLoader()
        self.rules = self.loader._load_rule_data()["rules"]
        self.ioc_index = self.loader._load_ioc_index()

    def test_load_all_returns_six_rules(self):
        rules = self.loader.load_all()
        self.assertEqual(len(rules), 6)

    def test_valid_rules_pass_validation(self):
        rules = self.loader._validate_rules(
            self.rules,
            self.ioc_index,
        )
        self.assertEqual(len(rules), 6)

    def test_duplicate_rule_id_is_rejected(self):
        rules = copy.deepcopy(self.rules)
        rules.append(copy.deepcopy(rules[0]))

        with self.assertRaisesRegex(
            NetworkRuleLoadError,
            "Duplicate rule_id",
        ):
            self.loader._validate_rules(rules, self.ioc_index)

    def test_invalid_severity_is_rejected(self):
        rules = copy.deepcopy(self.rules)
        rules[0]["severity"] = "extreme"

        with self.assertRaisesRegex(
            NetworkRuleLoadError,
            "severity",
        ):
            self.loader._validate_rules(rules, self.ioc_index)

    def test_unknown_ioc_reference_is_rejected(self):
        rule = copy.deepcopy(self.rules[0])
        rule["conditions"]["indicator_ref"]["indicator_id"] = (
            "IOC-UNKNOWN"
        )

        errors = self.loader._validate_ioc_reference(
            rule,
            self.ioc_index,
        )

        self.assertTrue(errors)
        self.assertIn("Unknown IOC reference", errors[0])

    def test_ioc_type_mismatch_is_rejected(self):
        rule = copy.deepcopy(self.rules[0])
        rule["conditions"]["indicator_ref"]["indicator_type"] = (
            "domain"
        )

        errors = self.loader._validate_ioc_reference(
            rule,
            self.ioc_index,
        )

        self.assertTrue(errors)
        self.assertIn("IOC type mismatch", errors[0])

    def test_inactive_ioc_is_rejected(self):
        rule = copy.deepcopy(self.rules[0])
        ioc_index = copy.deepcopy(self.ioc_index)
        ioc_index["IOC-IP-001"]["status"] = "inactive"

        errors = self.loader._validate_ioc_reference(
            rule,
            ioc_index,
        )

        self.assertTrue(errors)
        self.assertIn("IOC is not active", errors[0])

    def test_rule_without_ioc_reference_is_valid(self):
        rule = copy.deepcopy(self.rules[2])

        errors = self.loader._validate_ioc_reference(
            rule,
            self.ioc_index,
        )

        self.assertEqual(errors, [])


    def test_public_load_ioc_index(self):
        ioc_index = self.loader.load_ioc_index()

        self.assertIsInstance(ioc_index, dict)
        self.assertIn("IOC-IP-001", ioc_index)
        self.assertIn("IOC-DOMAIN-001", ioc_index)
        self.assertEqual(ioc_index, self.ioc_index)


if __name__ == "__main__":
    unittest.main()
