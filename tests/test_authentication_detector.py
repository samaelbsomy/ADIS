import unittest

from modules.authentication_attacks.detector import detect


def make_event(event_id, event_type, timestamp, username, service="sshd",
               source_ip=None):
    return {
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": timestamp,
        "username": username,
        "service": service,
        "source_ip": source_ip,
    }


class AuthenticationDetectorTests(unittest.TestCase):

    def test_repeated_failed_logins(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 30, "alice"
            )
            for i in range(5)
        ]

        findings = detect(events)

        self.assertIn("AUTH-001", [f["rule_id"] for f in findings])

    def test_password_spraying(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 20, f"user{i}",
                source_ip="192.0.2.10"
            )
            for i in range(5)
        ]

        findings = detect(events)

        self.assertIn("AUTH-002", [f["rule_id"] for f in findings])

    def test_success_after_repeated_failures(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 10, "alice"
            )
            for i in range(3)
        ]

        events.append(
            make_event(
                "S1", "authentication_success",
                1050, "alice"
            )
        )

        findings = detect(events)

        self.assertIn("AUTH-003", [f["rule_id"] for f in findings])

    def test_no_alert_below_failure_threshold(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 30, "alice"
            )
            for i in range(4)
        ]

        findings = detect(events)

        self.assertEqual(findings, [])

    def test_password_spraying_requires_source_ip(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 20, f"user{i}"
            )
            for i in range(5)
        ]

        findings = detect(events)

        self.assertNotIn("AUTH-002", [f["rule_id"] for f in findings])

    def test_success_from_different_source_is_not_correlated(self):
        events = [
            make_event(
                f"F{i}", "authentication_failure",
                1000 + i * 10, "alice",
                source_ip="192.0.2.10"
            )
            for i in range(3)
        ]

        events.append(
            make_event(
                "S1", "authentication_success",
                1050, "alice",
                source_ip="192.0.2.20"
            )
        )

        findings = detect(events)

        self.assertNotIn("AUTH-003", [f["rule_id"] for f in findings])



    def test_session_open_does_not_count_as_authentication_success(self):
        events = [
            make_event(
                f"F{i}",
                "authentication_failure",
                1000 + i * 10,
                "alice",
                service="gdm-password"
            )
            for i in range(3)
        ]

        events.append(
            make_event(
                "SESSION1",
                "session_open",
                1050,
                "alice",
                service="gdm-password"
            )
        )

        findings = detect(events)

        self.assertNotIn("AUTH-003", [f["rule_id"] for f in findings])


if __name__ == "__main__":
    unittest.main()
