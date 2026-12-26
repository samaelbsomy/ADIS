import hashlib


def build_incident(rule, findings, correlation_value):
    finding_ids = sorted(
        str(finding.get("finding_id", ""))
        for finding in findings
    )

    incident_source = (
        str(rule["rule_id"]) + "|" + "|".join(finding_ids)
    )

    incident_id = hashlib.sha256(
        incident_source.encode("utf-8")
    ).hexdigest()

    timestamps = [
        finding["timestamp"]
        for finding in findings
        if isinstance(finding.get("timestamp"), (int, float))
    ]

    confidences = [
        finding["confidence"]
        for finding in findings
        if isinstance(finding.get("confidence"), (int, float))
        and not isinstance(finding.get("confidence"), bool)
    ]

    return {
        "incident_id": incident_id,
        "rule_id": rule["rule_id"],
        "title": rule.get("title", rule["rule_id"]),
        "severity": rule.get("incident_severity", "medium"),
        "confidence": (
            sum(confidences) / len(confidences)
            if confidences else None
        ),
        "timestamp_start": min(timestamps) if timestamps else None,
        "timestamp_end": max(timestamps) if timestamps else None,
        "correlation": {
            "field": rule["match_field"],
            "value": correlation_value
        },
        "finding_ids": finding_ids,
        "findings": findings,
        "evidence": [
            {
                "finding_id": finding.get("finding_id"),
                "source_module": finding.get("source_module"),
                "rule_id": finding.get("rule_id"),
                "reason": finding.get("reason"),
                "event_references": finding.get("event_references", [])
            }
            for finding in findings
        ]
    }
