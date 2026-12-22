import unittest
from datetime import datetime, timezone
from core.network_analysis_engine import NetworkAnalysisEngine
from core.network_behavior_analyzer import NetworkBehaviorAnalyzer
from core.network_allowlist_loader import NetworkAllowlistLoader
from core.network_allowlist import NetworkAllowlist
from core.authorized_scanner_loader import AuthorizedScannerLoader
from core.authorized_scanner import AuthorizedScanner

from core.network_rule_loader import NetworkRuleLoader
from core.scenario_loader import ScenarioLoader
from core.network_matcher import NetworkMatcher


class NetworkIntegrationTests(unittest.TestCase):

    def setUp(self):
        rule_loader = NetworkRuleLoader()

        self.rules = rule_loader.load_all()
        self.ioc_index = rule_loader._load_ioc_index()

        self.scenarios = ScenarioLoader().load_all()

        self.matcher = NetworkMatcher(
            self.rules,
            self.ioc_index,
        )

    def get_scenario(self, scenario_id):
        return next(
            scenario
            for scenario in self.scenarios
            if scenario["scenario_id"] == scenario_id
        )

    def collect_matches(self, scenario):
        matches = []

        for event in scenario["events"]:
            matches.extend(
                self.matcher.match_event(event)
            )

        return matches

    def test_benign_scenarios_have_no_ioc_matches(self):
        scenarios = [
            scenario
            for scenario in self.scenarios
            if scenario["expected_classification"] == "benign"
        ]

        self.assertGreater(len(scenarios), 0)

        for scenario in scenarios:
            with self.subTest(scenario=scenario["scenario_id"]):
                self.assertEqual(
                    self.collect_matches(scenario),
                    [],
                )

    def test_known_malicious_ip_scenario(self):
        scenario = self.get_scenario("MAL-KNOWN-IP-001")
        matches = self.collect_matches(scenario)

        self.assertEqual(len(matches), 2)

        self.assertEqual(
            {match["rule_id"] for match in matches},
            {"NET-001"},
        )

        self.assertTrue(
            all(
                match["indicator_id"] == "IOC-IP-001"
                for match in matches
            )
        )

    def test_known_malicious_domain_scenario(self):
        scenario = self.get_scenario("MAL-DOMAIN-SCENARIO-001")
        matches = self.collect_matches(scenario)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule_id"], "NET-002")
        self.assertEqual(
            matches[0]["indicator_id"],
            "IOC-DOMAIN-001",
        )


    def test_unified_engine_classifies_all_scenarios(self):
        fixed_now = datetime(
            2026, 12, 7, 12, 0,
            tzinfo=timezone.utc,
        )

        rules = NetworkRuleLoader().load_all()

        exceptions = NetworkAllowlistLoader().load_all()
        allowlist = NetworkAllowlist(exceptions)

        authorizations = AuthorizedScannerLoader().load_all(
            now=fixed_now
        )
        authorized_scanner = AuthorizedScanner(authorizations)

        analyzer = NetworkBehaviorAnalyzer(
            rules=rules,
            allowlist=allowlist,
            authorized_scanner=authorized_scanner,
        )

        engine = NetworkAnalysisEngine(
            behavior_analyzer=analyzer
        )

        self.assertEqual(len(authorizations), 1)

        for scenario in self.scenarios:
            with self.subTest(scenario=scenario["scenario_id"]):
                result = engine.analyze(scenario["events"])
                findings = result["findings"]

                if scenario["expected_classification"] == "benign":
                    self.assertEqual(findings, [])
                else:
                    self.assertGreater(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
