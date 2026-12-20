import json
import unittest
from pathlib import Path

from core.file_rule_loader import FileRuleLoader
from core.file_matcher import FileMatcher
from response.response_engine import FileResponseEngine


class FileDetectionResponseTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        rules = FileRuleLoader().load_all()
        cls.matcher = FileMatcher(rules)
        cls.response_engine = FileResponseEngine()

    def load_scenario(self, relative_path):
        path = Path(relative_path)
        return json.loads(path.read_text(encoding="utf-8"))

    def process_scenario(self, scenario):
        findings = self.matcher.match_events(
            scenario["events"],
            scenario.get("context", {})
        )

        actions = self.response_engine.process_findings(findings)

        return findings, actions

    def test_malicious_passwd_modification_queues_manual_review(self):
        scenario = self.load_scenario(
            "data/scenarios/malicious/"
            "MAL-UNAUTHORIZED-PASSWD-MODIFICATION-001.json"
        )

        findings, actions = self.process_scenario(scenario)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "FILE-001")
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["file_path"], "/etc/passwd")

        self.assertEqual(len(actions), 1)
        self.assertEqual(
            actions[0]["action"],
            "queue_for_manual_review"
        )
        self.assertEqual(actions[0]["status"], "pending")
        self.assertEqual(actions[0]["rule_id"], "FILE-001")
        self.assertEqual(
            actions[0]["event_id"],
            findings[0]["event_id"]
        )

    def test_authorized_admin_edit_produces_no_action(self):
        scenario = self.load_scenario(
            "data/scenarios/benign/"
            "BENIGN-AUTHORIZED-ADMIN-EDIT-001.json"
        )

        findings, actions = self.process_scenario(scenario)

        self.assertEqual(findings, [])
        self.assertEqual(actions, [])

    def test_authorized_apt_update_produces_no_action(self):
        scenario = self.load_scenario(
            "data/scenarios/benign/"
            "BENIGN-APT-UPDATE-001.json"
        )

        findings, actions = self.process_scenario(scenario)

        self.assertEqual(findings, [])
        self.assertEqual(actions, [])


if __name__ == "__main__":
    unittest.main()
