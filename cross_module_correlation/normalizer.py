from datetime import datetime, timezone


def parse_timestamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)

    if not isinstance(value, str) or not value.strip():
        return None

    try:
        return float(value)
    except ValueError:
        pass

    try:
        parsed = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.timestamp()

    except ValueError:
        return None


def normalize_finding(finding, source_module=None, referenced_events=None):
    evidence = finding.get("evidence") or {}

    if not isinstance(evidence, dict):
        evidence = {}

    module = source_module or finding.get("detector") or "unknown"

    severity = str(finding.get("severity", "unknown")).lower()

    if severity not in {"low", "medium", "high", "critical"}:
        severity = "unknown"

    references = finding.get(
        "event_references",
        finding.get("event_reference", [])
    )

    if isinstance(references, str):
        references = [references]

    if not isinstance(references, list):
        references = []

    references = list(dict.fromkeys(
        str(ref) for ref in references if ref is not None
    ))

    process = {
        "pid": evidence.get("pid"),
        "ppid": evidence.get("ppid"),
        "executable": evidence.get("executable")
    }

    identity = {
        "uid": evidence.get("uid"),
        "username": evidence.get("username")
    }

    network = {
        "source_ip": evidence.get("source_ip"),
        "destination_ip": evidence.get("destination_ip")
    }

    event_timestamps = [
        timestamp
        for event in (referenced_events or [])
        if isinstance(event, dict)
        for timestamp in [parse_timestamp(event.get("timestamp"))]
        if timestamp is not None
    ]

    timestamp = parse_timestamp(finding.get("timestamp"))

    if timestamp is None and event_timestamps:
        timestamp = min(event_timestamps)

    if timestamp is None:
        timestamp = parse_timestamp(evidence.get("timestamp"))

    confidence = finding.get("confidence")

    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        confidence = None
    elif not 0 <= confidence <= 1:
        confidence = None
    else:
        confidence = float(confidence)

    return {
        "finding_id": str(finding.get("finding_id", "")),
        "source_module": str(module),
        "rule_id": str(finding.get("rule_id", "")),
        "severity": severity,
        "confidence": confidence,
        "timestamp": timestamp,
        "process": process,
        "identity": identity,
        "network": network,
        "event_references": references,
        "evidence": evidence,
        "reason": finding.get("reason")
    }
