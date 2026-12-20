import argparse
import json
from pathlib import Path

from modules.privilege_escalation.detector import (
    detect as detect_root_escalation,
    load_jsonl,
)
from modules.privilege_escalation.capability_detector import (
    detect_capability_grants,
)
from modules.privilege_escalation.privileged_execution_detector import (
    detect_privileged_executions,
)


def get_event_order(event):
    try:
        timestamp = float(event.get("timestamp"))
    except (TypeError, ValueError):
        timestamp = 0

    event_id = str(event.get("event_id", ""))

    try:
        serial = int(event_id.rsplit("-", 1)[-1])
    except ValueError:
        serial = -1

    return timestamp, serial


def detect_all(privilege_events, process_events=None):
    process_events = process_events or []

    root_findings = detect_root_escalation(
        privilege_events,
        process_events,
    )

    capability_findings = detect_capability_grants(
        privilege_events,
        process_events,
    )

    privileged_execution_findings = detect_privileged_executions(
        process_events,
    )

    all_findings = (
        root_findings
        + capability_findings
        + privileged_execution_findings
    )

    event_order = {}

    for event in privilege_events + process_events:
        event_order[event.get("event_id")] = get_event_order(event)

    all_findings.sort(
        key=lambda finding: event_order.get(
            finding.get("event_reference"),
            (0, -1),
        )
    )

    return all_findings


def process_file(input_path, output_path, process_input=None):
    privilege_events = load_jsonl(input_path)

    process_events = (
        load_jsonl(process_input)
        if process_input
        else []
    )

    findings = detect_all(privilege_events, process_events)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as file:
        for finding in findings:
            file.write(json.dumps(finding) + "\n")

    rule_counts = {
        "PRIV-001": 0,
        "PRIV-002": 0,
        "PRIV-003": 0,
    }

    for finding in findings:
        rule_id = finding.get("rule_id")

        if rule_id in rule_counts:
            rule_counts[rule_id] += 1

    return {
        "privilege_events_processed": len(privilege_events),
        "process_events_loaded": len(process_events),
        "process_events_file_provided": process_input is not None,
        "process_events_available": len(process_events) > 0,
        "privileged_execution_detection_status": (
            "ready"
            if process_events
            else "empty_process_events"
            if process_input is not None
            else "no_process_events"
        ),
        "findings_detected": len(findings),
        "findings_by_rule": rule_counts,
        "output_file": str(output),
    }


def main():
    parser = argparse.ArgumentParser(
        description="ADIS Privilege Escalation Detection Engine"
    )

    parser.add_argument(
        "input",
        help="Input normalized privilege events JSONL file",
    )

    parser.add_argument(
        "output",
        help="Output combined findings JSONL file",
    )

    parser.add_argument(
        "--process-events",
        help="Optional normalized process events JSONL file",
    )

    args = parser.parse_args()

    result = process_file(
        args.input,
        args.output,
        args.process_events,
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
