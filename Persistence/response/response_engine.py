class ResponseEngine:
    """Safely translate detection matches into response actions."""

    SUPPORTED_RESPONSES = {
        "manual_review": "queue_for_manual_review",
    }

    def process(self, matches, event_context=None):
        if not isinstance(matches, list):
            raise TypeError("matches must be a list")

        if event_context is None:
            event_context = {}

        if not isinstance(event_context, dict):
            raise TypeError("event_context must be a dictionary")

        actions = []

        for match in matches:
            if not isinstance(match, dict):
                continue

            rule_id = match.get("rule_id", "unknown")
            response = match.get("response")

            action = self.SUPPORTED_RESPONSES.get(response)

            if action is None:
                actions.append({
                    "rule_id": rule_id,
                    "action": "manual_review_required",
                    "status": "unsupported_response",
                    "reason": "Unsupported or missing response policy",
                })
                continue

            actions.append({
                "rule_id": rule_id,
                "action": action,
                "status": "pending",
                "severity": match.get("severity", "unknown"),
                "reason": match.get("name", "Detection rule matched"),
                "event": event_context.get("event"),
                "path": event_context.get("path"),
            })

        return actions
