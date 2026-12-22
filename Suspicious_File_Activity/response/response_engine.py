from datetime import datetime, timezone


class FileResponseEngine:

    VALID_RESPONSES = {
        "alert": "raise_alert",
        "manual_review": "queue_for_manual_review",
        "log_only": "record_event",
    }

    def process_findings(self, findings):
        actions = []

        for finding in findings:
            response = finding.get("response")

            if response not in self.VALID_RESPONSES:
                raise ValueError(
                    f"Unsupported response type: {response}"
                )

            action = {
                "rule_id": finding["rule_id"],
                "event_id": finding["event_id"],
                "severity": finding["severity"],
                "file_path": finding["file_path"],
                "action": self.VALID_RESPONSES[response],
                "status": "pending",
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
            }

            actions.append(action)

        return actions
