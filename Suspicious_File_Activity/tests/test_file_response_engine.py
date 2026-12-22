import unittest

from response.response_engine import FileResponseEngine


class FileResponseEngineTests(unittest.TestCase):

    def setUp(self):
        self.engine = FileResponseEngine()

    def make_finding(self, response):
        return {
            "rule_id": "FILE-001",
            "event_id": "FILE-EVT-000101",
            "severity": "critical",
            "file_path": "/etc/passwd",
            "response": response,
        }

    def test_manual_review_is_queued(self):
        actions = self.engine.process_findings([
            self.make_finding("manual_review")
        ])

        self.assertEqual(len(actions), 1)
        self.assertEqual(
            actions[0]["action"],
            "queue_for_manual_review"
        )
        self.assertEqual(actions[0]["status"], "pending")

    def test_alert_is_raised(self):
        actions = self.engine.process_findings([
            self.make_finding("alert")
        ])

        self.assertEqual(actions[0]["action"], "raise_alert")

    def test_log_only_records_event(self):
        actions = self.engine.process_findings([
            self.make_finding("log_only")
        ])

        self.assertEqual(actions[0]["action"], "record_event")

    def test_unsupported_response_is_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.process_findings([
                self.make_finding("automatic_delete")
            ])

    def test_empty_findings_return_empty_actions(self):
        actions = self.engine.process_findings([])
        self.assertEqual(actions, [])


if __name__ == "__main__":
    unittest.main()
