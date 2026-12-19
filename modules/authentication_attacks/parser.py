import json
import re
from datetime import datetime
from pathlib import Path


TIMESTAMP_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

PID_PATTERN = re.compile(r"^(?P<process>.+?)\[(?P<pid>\d+)\]$")

USER_PATTERN = re.compile(r"\buser=(?P<user>[^\s;]+)")

SSH_FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<source>\S+)"
)

SSH_INVALID_PATTERN = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<source>\S+)"
)

SSH_ACCEPTED_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<source>\S+)"
)

PAM_SESSION_PATTERN = re.compile(
    r"pam_unix\((?P<service>[^:]+):session\): "
    r"session opened for user (?P<user>[^\s(]+)"
)

PAM_FAILURE_PATTERN = re.compile(
    r"pam_unix\((?P<service>[^:]+):auth\): authentication failure"
)


def parse_timestamp(value):
    if not value:
        return None

    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        pass

    try:
        current_year = datetime.now().year
        parsed = datetime.strptime(
            f"{current_year} {value}",
            "%Y %b %d %H:%M:%S"
        )
        return parsed.timestamp()
    except ValueError:
        return None


def parse_line(line):
    line = line.strip()

    if not line:
        return None

    timestamp_match = TIMESTAMP_PATTERN.match(line)

    if not timestamp_match:
        return None

    timestamp = parse_timestamp(timestamp_match.group("timestamp"))

    if timestamp is None:
        return None

    remainder = line[timestamp_match.end():].strip()

    # Separate the syslog header from the original message.
    header, separator, message = remainder.partition(": ")

    if not separator:
        return None

    header_parts = header.split()

    if len(header_parts) < 2:
        return None

    process_token = header_parts[-1].rstrip("]")

    pid = None
    pid_match = PID_PATTERN.match(process_token)

    if pid_match:
        process = pid_match.group("process")
        pid = int(pid_match.group("pid"))
    else:
        process = process_token

    event = {
        "event_id": None,
        "timestamp": timestamp,
        "event_type": None,
        "username": None,
        "source_ip": None,
        "service": None,
        "process": process,
        "pid": pid,
        "source": "auth.log",
        "raw_message": message,
    }

    # SSH authentication failure.
    if process == "sshd":
        failed_match = SSH_FAILED_PATTERN.search(message)

        if failed_match:
            event.update({
                "event_type": "authentication_failure",
                "username": failed_match.group("user"),
                "source_ip": failed_match.group("source"),
                "service": "sshd",
            })
            return event

        invalid_match = SSH_INVALID_PATTERN.search(message)

        if invalid_match:
            event.update({
                "event_type": "authentication_failure",
                "username": invalid_match.group("user"),
                "source_ip": invalid_match.group("source"),
                "service": "sshd",
            })
            return event

        accepted_match = SSH_ACCEPTED_PATTERN.search(message)

        if accepted_match:
            event.update({
                "event_type": "authentication_success",
                "username": accepted_match.group("user"),
                "source_ip": accepted_match.group("source"),
                "service": "sshd",
            })
            return event

    # PAM authentication failure.
    failure_match = PAM_FAILURE_PATTERN.search(message)

    if failure_match:
        user_match = USER_PATTERN.search(message)

        event.update({
            "event_type": "authentication_failure",
            "username": user_match.group("user") if user_match else None,
            "service": failure_match.group("service"),
        })
        return event

    # Interactive PAM session opening.
    session_match = PAM_SESSION_PATTERN.search(message)

    if session_match:
        service = session_match.group("service")

        if service in {"gdm-password", "sshd", "login", "lightdm"}:
            event.update({
                "event_type": "session_open",
                "username": session_match.group("user"),
                "service": service,
            })
            return event

    return None


def parse_lines(lines):
    events = []

    for line_number, line in enumerate(lines, start=1):
        event = parse_line(line)

        if event is None:
            continue

        event["event_id"] = f"AUTH-{line_number}"
        events.append(event)

    events.sort(key=lambda event: event["timestamp"])

    return events


def parse_file(input_path, output_path):
    input_file = Path(input_path)
    output_file = Path(output_path)

    with input_file.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:
        events = parse_lines(file)

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with output_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    return {
        "input_file": str(input_file),
        "events_parsed": len(events),
        "failed_events": sum(
            event["event_type"] == "authentication_failure"
            for event in events
        ),
        "successful_events": sum(
            event["event_type"] == "authentication_success"
            for event in events
        ),
        "session_open_events": sum(
            event["event_type"] == "session_open"
            for event in events
        ),
        "output_file": str(output_file),
    }
