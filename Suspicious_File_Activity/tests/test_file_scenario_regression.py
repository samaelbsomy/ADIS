import json
import unittest
from pathlib import Path

from core.file_matcher import FileMatcher
from core.file_rule_loader import FileRuleLoader


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_ROOT = PROJECT_ROOT / "data/scenarios"


class FileScenarioRegressionTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        loader = FileRuleLoader()
        cls.matcher = FileMatcher(loader.load_all())

    def test_all_scenarios_match_expected_results(self):
        scenario_count = 0
        event_count = 0

        for classification in ("benign", "malicious"):
            folder = SCENARIOS_ROOT / classification

            for path in sorted(folder.glob("*.json")):
                scenario_count += 1

                with self.subTest(scenario=path.name):
                    scenario = json.loads(
                        path.read_text(encoding="utf-8")
                    )

                    expected = scenario["expected_result"]
                    context = scenario.get("context", {})

                    self.assertEqual(
                        scenario["classification"],
                        classification
                    )

                    scenario_findings = []

                    for event in scenario["events"]:
                        findings = self.matcher.match_event(
                            event,
                            context
                        )
                        scenario_findings.extend(findings)
                        event_count += 1

                    if expected["detection"] == "no_alert":
                        self.assertEqual(
                            scenario_findings,
                            [],
                            msg=f"Unexpected alert in {path.name}"
                        )

                    elif expected["detection"] == "alert":
                        self.assertGreater(
                            len(scenario_findings),
                            0,
                            msg=f"Expected alert missing in {path.name}"
                        )

                        expected_severity = expected.get("severity")

                        if expected_severity:
                            self.assertTrue(
                                any(
                                    finding["severity"] == expected_severity
                                    for finding in scenario_findings
                                ),
                                msg=(
                                    f"Expected severity "
                                    f"{expected_severity} not found "
                                    f"in {path.name}"
                                )
                            )

                    else:
                        self.fail(
                            f"Unknown expected detection value "
                            f"in {path.name}: {expected['detection']}"
                        )

        self.assertEqual(scenario_count, 10)
        self.assertEqual(event_count, 10)


if __name__ == "__main__":
    unittest.main()
