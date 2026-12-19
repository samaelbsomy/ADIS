import json
from collections import defaultdict
from pathlib import Path


RULES = {
    "AUTH-001": {
        "name": "Repeated Failed Login Attempts",
        "threshold": 5,
        "window_seconds": 300,
    },
    "AUTH-002": {
        "name": "Password Spraying",
        "threshold": 5,
        "window_seconds": 300,
    },
    "AUTH-003": {
        "name": "Successful Login After Repeated Failures",
        "threshold": 3,
        "window_seconds": 600,
    },
}


def make_finding(rule_id, severity, confidence, reason, evidence, event_ids):
    first_event_id = event_ids[0] if event_ids else "UNKNOWN"

    return {
        "finding_id": f"{rule_id}-{first_event_id}",
        "rule_id": rule_id,
        "severity": severity,
        "confidence": confidence,
        "reason": reason,
        "evidence": evidence,
        "event_reference": event_ids,
    }


def detect_repeated_failures(events):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event_type") != "authentication_failure":
            continue

        username = event.get("username")
        service = event.get("service")

        if not username or not service:
            continue

        grouped[(username, service)].append(event)

    findings = []
    threshold = RULES["AUTH-001"]["threshold"]
    window = RULES["AUTH-001"]["window_seconds"]

    for (username, service), failures in grouped.items():
        failures.sort(key=lambda item: item["timestamp"])

        for index, first in enumerate(failures):
            window_events = [
                event for event in failures[index:]
                if event["timestamp"] - first["timestamp"] <= window
            ]

            if len(window_events) < threshold:
                continue

            event_ids = [
                event["event_id"] for event in window_events
            ]

            source_ips = sorted({
                event["source_ip"]
                for event in window_events
                if event.get("source_ip")
            })

            findings.append(make_finding(
                "AUTH-001",
                "high" if source_ips else "medium",
                0.90 if source_ips else 0.80,
                f"{len(window_events)} failed login attempts "
                f"targeted account '{username}' through '{service}'.",
                {
                    "username": username,
                    "service": service,
                    "failed_attempts": len(window_events),
                    "window_seconds": window,
                    "source_ips": source_ips,
                },
                event_ids,
            ))
            break

    return findings


def detect_password_spraying(events):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event_type") != "authentication_failure":
            continue

        source_ip = event.get("source_ip")
        username = event.get("username")

        if not source_ip or not username:
            continue

        grouped[source_ip].append(event)

    findings = []
    threshold = RULES["AUTH-002"]["threshold"]
    window = RULES["AUTH-002"]["window_seconds"]

    for source_ip, failures in grouped.items():
        failures.sort(key=lambda item: item["timestamp"])

        for index, first in enumerate(failures):
            window_events = [
                event for event in failures[index:]
                if event["timestamp"] - first["timestamp"] <= window
            ]

            usernames = sorted({
                event["username"] for event in window_events
            })

            if len(usernames) < threshold:
                continue

            event_ids = [
                event["event_id"] for event in window_events
            ]

            findings.append(make_finding(
                "AUTH-002",
                "high",
                0.90,
                f"Source {source_ip} generated failed login attempts "
                f"against {len(usernames)} different accounts.",
                {
                    "source_ip": source_ip,
                    "targeted_accounts": usernames,
                    "unique_accounts": len(usernames),
                    "failed_attempts": len(window_events),
                    "window_seconds": window,
                },
                event_ids,
            ))
            break

    return findings


def detect_success_after_failures(events):
    sorted_events = sorted(
        events,
        key=lambda item: item["timestamp"]
    )

    findings = []
    threshold = RULES["AUTH-003"]["threshold"]
    window = RULES["AUTH-003"]["window_seconds"]

    for success in sorted_events:
        if success.get("event_type") != "authentication_success":
            continue

        username = success.get("username")
        service = success.get("service")

        if not username or not service:
            continue

        success_ip = success.get("source_ip")

        previous_failures = []

        for event in sorted_events:
            if event["timestamp"] >= success["timestamp"]:
                break

            if event.get("event_type") != "authentication_failure":
                continue

            if event.get("username") != username:
                continue

            if event.get("service") != service:
                continue

            age = success["timestamp"] - event["timestamp"]

            if age > window:
                continue

            # Correlate only matching source values; None/None is a lower-confidence local correlation.
            if event.get("source_ip") != success_ip:
                continue

            previous_failures.append(event)

        if len(previous_failures) < threshold:
            continue

        event_ids = [
            event["event_id"] for event in previous_failures
        ]
        event_ids.append(success["event_id"])

        findings.append(make_finding(
            "AUTH-003",
            "high" if success_ip else "medium",
            0.90 if success_ip else 0.75,
            f"Account '{username}' had repeated failed attempts "
            f"followed by a successful authentication.",
            {
                "username": username,
                "service": service,
                "source_ip": success_ip,
                "failed_attempts": len(previous_failures),
                "window_seconds": window,
                "successful_event": success["event_id"],
            },
            event_ids,
        ))

    return findings


def detect(events):
    findings = []

    findings.extend(detect_repeated_failures(events))
    findings.extend(detect_password_spraying(events))
    findings.extend(detect_success_after_failures(events))

    findings.sort(
        key=lambda finding: (
            finding["rule_id"],
            finding["finding_id"]
        )
    )

    return findings


def process_file(input_path, output_path):
    input_file = Path(input_path)
    output_file = Path(output_path)

    events = []

    with input_file.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            events.append(json.loads(line))

    findings = detect(events)

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with output_file.open("w", encoding="utf-8") as file:
        for finding in findings:
            file.write(json.dumps(finding) + "\n")

    return {
        "input_file": str(input_file),
        "events_processed": len(events),
        "findings_detected": len(findings),
        "rule_counts": {
            rule_id: sum(
                finding["rule_id"] == rule_id
                for finding in findings
            )
            for rule_id in RULES
        },
        "output_file": str(output_file),
    }
