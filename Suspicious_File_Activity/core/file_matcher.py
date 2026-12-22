class FileMatcher:
    APPROVED_AUTHORIZATIONS = {
        "approved_administrator_change",
        "approved_package_update",
        "approved_configuration_management",
        "authorized_package_management",
        "authorized_log_maintenance",
    }

    def __init__(self, rules):
        self.rules = [
            rule for rule in rules
            if rule.get("enabled") is True
        ]

    @staticmethod
    def _matches_path(file_path, conditions):
        sensitive_paths = conditions.get("sensitive_paths", [])

        if file_path in sensitive_paths:
            return True

        path_prefixes = conditions.get("path_prefixes", [])

        for prefix in path_prefixes:
            normalized_prefix = prefix.rstrip("/") + "/"

            if file_path.startswith(normalized_prefix):
                return True

        return False

    @staticmethod
    def _matches_event(event, conditions):
        event_types = conditions.get("event_types")
        operations = conditions.get("operations")

        if event_types and event.get("event_type") not in event_types:
            return False

        if operations and event.get("operation") not in operations:
            return False

        return True

    def match_event(self, event, context=None):
        context = context or {}
        findings = []

        for rule in self.rules:
            conditions = rule["conditions"]

            if not self._matches_event(event, conditions):
                continue

            if not self._matches_path(
                event["file_path"],
                conditions
            ):
                continue

            authorization_required = conditions.get(
                "authorization_required",
                False
            )

            authorization = context.get("authorization")

            if (
                authorization_required
                and authorization in self.APPROVED_AUTHORIZATIONS
            ):
                continue

            missing_evidence = [
                field
                for field in rule["evidence_required"]
                if event.get(field) is None
                or event.get(field) == ""
            ]

            findings.append({
                "rule_id": rule["rule_id"],
                "rule_name": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "event_id": event["event_id"],
                "file_path": event["file_path"],
                "authorization": authorization,
                "authorization_status": (
                    "approved"
                    if authorization in self.APPROVED_AUTHORIZATIONS
                    else "missing_or_unrecognized"
                ),
                "missing_evidence": missing_evidence,
                "evidence_complete": not missing_evidence,
                "response": rule["response"],
            })

        return findings

    def match_events(self, events, context=None):
        findings = []

        for event in events:
            findings.extend(
                self.match_event(event, context)
            )

        return findings
