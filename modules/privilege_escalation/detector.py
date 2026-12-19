import argparse
import json
import math
import shlex
from pathlib import Path


RULE_ID = "PRIV-001"
RULE_NAME = "Unexpected Root Privilege Assignment"
TRUSTED_PRIVILEGE_MANAGER = "/usr/bin/sudo"
PROCESS_CONTEXT_WINDOW = 5.0
POST_TRANSITION_CONTEXT_WINDOW = 1.0


def get_timestamp(event):
    try:
        timestamp = float(event.get("timestamp"))
    except (TypeError, ValueError):
        return None

    return timestamp if math.isfinite(timestamp) else None


def get_serial(event):
    event_id = str(event.get("event_id", ""))

    try:
        return int(event_id.rsplit("-", 1)[-1])
    except ValueError:
        return -1


def get_sort_key(event):
    timestamp = get_timestamp(event)

    if timestamp is None:
        raise ValueError("Cannot sort an event without a valid timestamp")

    return timestamp, get_serial(event)


def get_requested_euid(event):
    syscall = event.get("syscall")
    requested_ids = event.get("requested_ids") or {}

    if syscall == "setuid":
        return requested_ids.get("uid")

    if syscall in {"setreuid", "setresuid"}:
        return requested_ids.get("euid")

    return None


def find_process_context(privilege_event, process_events):
    privilege_pid = privilege_event.get("pid")
    privilege_time = get_timestamp(privilege_event)

    if privilege_pid is None or privilege_time is None:
        return None

    privilege_order = get_sort_key(privilege_event)
    privilege_executable = privilege_event.get("executable")
    candidates = []

    for process_event in process_events:
        if process_event.get("pid") != privilege_pid:
            continue

        process_time = get_timestamp(process_event)

        if process_time is None:
            continue

        process_order = get_sort_key(process_event)

        if process_order > privilege_order:
            continue

        if privilege_time - process_time > PROCESS_CONTEXT_WINDOW:
            continue

        process_executable = process_event.get("executable")

        if (
            privilege_executable
            and process_executable
            and privilege_executable != process_executable
        ):
            continue

        candidates.append((process_order, process_event))

    if not candidates:
        return None

    _, nearest_event = max(candidates, key=lambda item: item[0])

    return {
        "event_id": nearest_event.get("event_id"),
        "timestamp": nearest_event.get("timestamp"),
        "pid": nearest_event.get("pid"),
        "ppid": nearest_event.get("ppid"),
        "executable": nearest_event.get("executable"),
        "command_line": nearest_event.get("command_line"),
        "comm": nearest_event.get("comm"),
    }



def find_post_transition_context(privilege_event, process_events):
    privilege_pid = privilege_event.get("pid")
    privilege_time = get_timestamp(privilege_event)
    identity = privilege_event.get("identity_snapshot") or {}
    privilege_auid = identity.get("auid")

    if privilege_pid is None or privilege_time is None:
        return None

    if privilege_auid is None or privilege_auid == 0:
        return None

    privilege_order = get_sort_key(privilege_event)
    candidates = []

    for process_event in process_events:
        if process_event.get("pid") != privilege_pid:
            continue

        process_time = get_timestamp(process_event)
        if process_time is None:
            continue

        process_order = get_sort_key(process_event)

        if process_order <= privilege_order:
            continue

        if process_time - privilege_time > POST_TRANSITION_CONTEXT_WINDOW:
            continue

        if process_event.get("euid") != 0:
            continue

        if process_event.get("auid") != privilege_auid:
            continue

        executable = process_event.get("executable")
        command_line = process_event.get("command_line") or ""

        if not executable or not command_line:
            continue

        try:
            arguments = shlex.split(command_line)
        except ValueError:
            continue

        if not arguments:
            continue

        if Path(arguments[0]).name != Path(executable).name:
            continue

        candidates.append((process_order, process_event))

    if not candidates:
        return None

    _, nearest_event = min(candidates, key=lambda item: item[0])

    return {
        "event_id": nearest_event.get("event_id"),
        "timestamp": nearest_event.get("timestamp"),
        "pid": nearest_event.get("pid"),
        "ppid": nearest_event.get("ppid"),
        "executable": nearest_event.get("executable"),
        "command_line": nearest_event.get("command_line"),
        "comm": nearest_event.get("comm"),
        "euid": nearest_event.get("euid"),
        "auid": nearest_event.get("auid"),
    }


def is_expected_sudo_transition(event, process_context, post_transition_context=None):
    identity = event.get("identity_snapshot") or {}

    if event.get("executable") != TRUSTED_PRIVILEGE_MANAGER:
        return False

    auid = identity.get("auid")
    tty = identity.get("tty")

    if auid is None or auid == 0:
        return False

    if not tty or tty == "(none)":
        return False

    if process_context:
        command_line = process_context.get("command_line") or ""

        try:
            arguments = shlex.split(command_line)
        except ValueError:
            arguments = []

        if arguments and Path(arguments[0]).name == "sudo":
            return True

    return post_transition_context is not None


def detect(events, process_events=None):
    findings = []
    previous_euid_by_process = {}
    process_events = process_events or []

    # Exclude PIDs whose events cannot be reliably ordered.
    invalid_timestamp_pids = {
        event.get("pid")
        for event in events
        if event.get("pid") is not None
        and get_timestamp(event) is None
    }

    valid_events = [
        event for event in events
        if get_timestamp(event) is not None
        and event.get("pid") not in invalid_timestamp_pids
    ]

    for event in sorted(valid_events, key=get_sort_key):
        pid = event.get("pid")
        identity = event.get("identity_snapshot") or {}
        current_euid = identity.get("euid")
        auid = identity.get("auid")
        session_id = identity.get("session_id")

        if pid is None or current_euid is None:
            continue

        # AUID and session ID reduce state carry-over across login sessions.
        process_key = (pid, auid, session_id)
        previous_euid = previous_euid_by_process.get(process_key)

        if event.get("success") is not True:
            previous_euid_by_process[process_key] = current_euid
            continue

        requested_euid = get_requested_euid(event)
        auid = identity.get("auid")

        is_root_transition = (
            previous_euid is not None
            and previous_euid != 0
            and current_euid == 0
            and requested_euid == 0
        )

        is_non_root_login = auid is not None and auid != 0

        if not is_root_transition or not is_non_root_login:
            previous_euid_by_process[process_key] = current_euid
            continue

        process_context = find_process_context(event, process_events)
        post_transition_context = find_post_transition_context(
            event,
            process_events,
        )

        if is_expected_sudo_transition(
            event,
            process_context,
            post_transition_context,
        ):
            previous_euid_by_process[process_key] = current_euid
            continue

        is_sudo_executable = (
            event.get("executable") == TRUSTED_PRIVILEGE_MANAGER
        )

        findings.append({
            "finding_id": f"{RULE_ID}-{event.get('event_id')}",
            "rule_id": RULE_ID,
            "rule_name": RULE_NAME,
            "severity": "medium" if is_sudo_executable else "high",
            "confidence": 0.65 if is_sudo_executable else 0.85,
            "reason": (
                "A process changed its effective UID from a non-root "
                "identity to root. The available execution context did "
                "not establish a recognized interactive sudo invocation."
            ),
            "evidence": {
                "pid": pid,
                "previous_euid": previous_euid,
                "current_euid": current_euid,
                "requested_euid": requested_euid,
                "auid": auid,
                "tty": identity.get("tty"),
                "executable": event.get("executable"),
                "comm": event.get("comm"),
                "proctitle": event.get("proctitle"),
                "syscall": event.get("syscall"),
                "process_context": process_context,
                "post_transition_context": post_transition_context,
            },
            "event_reference": event.get("event_id"),
        })

        previous_euid_by_process[process_key] = current_euid

    return findings


def load_jsonl(input_path):
    events = []

    with open(input_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return events


def process_file(input_path, output_path, process_input=None):
    events = load_jsonl(input_path)

    process_events = (
        load_jsonl(process_input)
        if process_input
        else []
    )

    findings = detect(events, process_events)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as file:
        for finding in findings:
            file.write(json.dumps(finding) + "\n")

    return {
        "events_processed": len(events),
        "process_events_loaded": len(process_events),
        "findings_detected": len(findings),
        "output_file": str(output),
    }


def main():
    parser = argparse.ArgumentParser(
        description="ADIS privilege escalation detector"
    )

    parser.add_argument(
        "input",
        help="Input normalized privilege events",
    )

    parser.add_argument(
        "output",
        help="Output detected findings",
    )

    parser.add_argument(
        "--process-events",
        help="Optional normalized process events file",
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
