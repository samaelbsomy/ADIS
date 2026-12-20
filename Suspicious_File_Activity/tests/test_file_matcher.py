import json
import unittest
from pathlib import Path

from core.file_matcher import FileMatcher
from core.file_rule_loader import FileRuleLoader


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FileMatcherTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        loader = FileRuleLoader()
        cls.rules = loader.load_all()
        cls.matcher = FileMatcher(cls.rules)

        scenario_path = (
            PROJECT_ROOT
            / "data/scenarios/benign/"
            / "BENIGN-AUTHORIZED-ADMIN-EDIT-001.json"
        )

        cls.scenario = json.loads(
            scenario_path.read_text(encoding="utf-8")
        )

        cls.event = cls.scenario["events"][0]

    def test_authorized_admin_edit_is_not_detected(self):
        findings = self.matcher.match_event(
            self.event,
            self.scenario["context"]
        )

        self.assertEqual(findings, [])

    def test_same_edit_without_authorization_is_detected(self):
        findings = self.matcher.match_event(
            self.event,
            {}
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "FILE-001")
        self.assertEqual(
            findings[0]["authorization_status"],
            "missing_or_unrecognized"
        )

    def test_unknown_authorization_does_not_suppress_detection(self):
        findings = self.matcher.match_event(
            self.event,
            {"authorization": "unknown_approval"}
        )

        self.assertEqual(len(findings), 1)

    def test_disabled_rule_is_ignored(self):
        disabled_rules = [
            dict(self.rules[0], enabled=False)
        ]

        matcher = FileMatcher(disabled_rules)

        findings = matcher.match_event(self.event, {})

        self.assertEqual(findings, [])

    def test_missing_evidence_is_reported(self):
        event = dict(self.event)
        event.pop("process_name")

        findings = self.matcher.match_event(event, {})

        self.assertEqual(len(findings), 1)
        self.assertIn("process_name", findings[0]["missing_evidence"])
        self.assertFalse(findings[0]["evidence_complete"])


    def test_sensitive_directory_file_creation_is_detected(self):
        event = {
            "event_id": "FILE-EVT-900001",
            "event_type": "file_created",
            "operation": "create",
            "file_path": "/etc/pam.d/unauthorized.conf",
            "new_hash": "a" * 64,
            "process_name": "unknown",
            "user_name": "attacker",
        }

        findings = self.matcher.match_event(event, {})

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "FILE-005")

    def test_sensitive_directory_symlink_is_detected(self):
        event = {
            "event_id": "FILE-EVT-900002",
            "event_type": "symlink_created",
            "operation": "symlink_create",
            "file_path": "/etc/pam.d/unauthorized-link",
            "symlink_target": "/tmp/untrusted.conf",
            "process_name": "unknown",
            "user_name": "attacker",
        }

        findings = self.matcher.match_event(event, {})

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "FILE-007")

    def test_similar_directory_name_does_not_match(self):
        event = {
            "event_id": "FILE-EVT-900003",
            "event_type": "file_created",
            "operation": "create",
            "file_path": "/etc/pam.d-backup/unauthorized.conf",
            "new_hash": "a" * 64,
            "process_name": "unknown",
            "user_name": "attacker",
        }

        findings = self.matcher.match_event(event, {})

        self.assertEqual(findings, [])

    def test_path_outside_sensitive_directory_does_not_match(self):
        event = {
            "event_id": "FILE-EVT-900004",
            "event_type": "file_created",
            "operation": "create",
            "file_path": "/tmp/unauthorized.conf",
            "new_hash": "a" * 64,
            "process_name": "unknown",
            "user_name": "attacker",
        }

        findings = self.matcher.match_event(event, {})

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
