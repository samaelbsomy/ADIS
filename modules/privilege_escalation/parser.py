import json
import re
import sys
from pathlib import Path

# Reuse the existing Auditd record parser.
COLLECTORS_DIR = Path(__file__).resolve().parents[2] / "collectors"
sys.path.insert(0, str(COLLECTORS_DIR))

from auditd_parser import parse_record


# Linux x86_64 syscall numbers.
SYSCALL_NAMES = {
    "105": "setuid",
    "106": "setgid",
    "113": "setreuid",
    "114": "setregid",
    "117": "setresuid",
    "119": "setresgid",
    "122": "setfsuid",
    "123": "setfsgid",
    "126": "capset",
}

IDENTITY_FIELDS = (
    "uid", "euid", "suid", "fsuid",
    "gid", "egid", "sgid", "fsgid",
    "auid",
)


def parse_decimal(value):
    """Parse a decimal Auditd identity value."""
    if value is None or value in ("", "4294967295"):
        return None

    try:
        return int(value, 10)
    except ValueError:
        return None


def parse_hex_argument(value):
    """
    Parse syscall arguments, which Auditd reports in hexadecimal.
    Return None for invalid values.
    """
    if value is None:
        return None

    try:
        return int(value, 16)
    except ValueError:
        return None


def normalize_requested_id(value):
    """
    For setresuid/setresgid, all-bits-one means 'leave unchanged'.
    Auditd may represent it as ffffffff or ffffffffffffffff.
    """
    if value is None:
        return None

    if value.lower() in ("ffffffff", "ffffffffffffffff"):
        return None

    return parse_hex_argument(value)


def collect_proctitle(records):
    """Decode the PROCTITLE record, if available."""
    for record in records:
        if record["record_type"] != "PROCTITLE":
            continue

        encoded = record["fields"].get("proctitle", "")

        if not encoded or not re.fullmatch(r"[0-9a-fA-F]+", encoded):
            continue

        if len(encoded) % 2:
            continue

        try:
            decoded = bytes.fromhex(encoded)
            parts = decoded.rstrip(b"\x00").split(b"\x00")
            return [part.decode("utf-8", errors="replace") for part in parts]
        except ValueError:
            continue

    return []


def collect_capabilities(records):
    """Extract capability sets from a CAPSET record."""
    for record in records:
        if record["record_type"] != "CAPSET":
            continue

        fields = record["fields"]

        return {
            "inheritable": fields.get("cap_pi"),
            "permitted": fields.get("cap_pp"),
            "effective": fields.get("cap_pe"),
            "ambient": fields.get("cap_pa"),
        }

    return None


def collect_requested_ids(syscall_name, fields):
    """Extract requested UID/GID values from syscall arguments."""
    argument_names = {
        "setuid": ("uid",),
        "setgid": ("gid",),
        "setreuid": ("ruid", "euid"),
        "setregid": ("rgid", "egid"),
        "setresuid": ("ruid", "euid", "suid"),
        "setresgid": ("rgid", "egid", "sgid"),
        "setfsuid": ("fsuid",),
        "setfsgid": ("fsgid",),
    }

    names = argument_names.get(syscall_name)

    if names is None:
        return None

    requested = {}

    for index, name in enumerate(names):
        raw_value = fields.get(f"a{index}")
        requested[name] = normalize_requested_id(raw_value)

    return requested


def normalize_privilege_event(records):
    """Convert one grouped Auditd privilege event into a normalized event."""
    syscall_records = [
        record for record in records
        if record["record_type"] == "SYSCALL"
    ]

    if not syscall_records:
        return None

    syscall = syscall_records[0]
    fields = syscall["fields"]

    if fields.get("key") != "adis_priv":
        return None

    arch = fields.get("arch", "unknown")
    syscall_number = fields.get("syscall", "unknown")

    syscall_name = fields.get("SYSCALL")
    if not syscall_name:
        syscall_name = SYSCALL_NAMES.get(syscall_number, "unknown")

    if syscall_name not in {
        "setuid", "setgid",
        "setreuid", "setregid",
        "setresuid", "setresgid",
        "setfsuid", "setfsgid",
        "capset",
    }:
        return None

    identity = {
        name: parse_decimal(fields.get(name))
        for name in IDENTITY_FIELDS
    }

    identity["tty"] = (
        None if fields.get("tty") in (None, "(none)")
        else fields.get("tty")
    )

    session_id = fields.get("ses")
    identity["session_id"] = parse_decimal(session_id)

    proctitle_argv = collect_proctitle(records)

    return {
        "event_id": f"PRIV-AUDIT-{syscall['serial']}",
        "timestamp": syscall["timestamp"],
        "pid": parse_decimal(fields.get("pid")),
        "ppid": parse_decimal(fields.get("ppid")),
        "architecture": arch,
        "syscall_number": syscall_number,
        "syscall": syscall_name,
        "success": fields.get("success") == "yes",
        "syscall_result": parse_decimal(fields.get("exit")),
        "identity_snapshot": identity,
        "requested_ids": collect_requested_ids(syscall_name, fields),
        "capability_sets": (
            collect_capabilities(records)
            if syscall_name == "capset"
            else None
        ),
        "executable": fields.get("exe"),
        "comm": fields.get("comm"),
        "proctitle": " ".join(proctitle_argv) if proctitle_argv else None,
        "source": "auditd",
    }


def parse_lines(lines):
    """Group Auditd records by serial and normalize privilege events."""
    grouped = {}

    for line in lines:
        record = parse_record(line)

        if record is None:
            continue

        grouped.setdefault(record["serial"], []).append(record)

    events = []

    for records in grouped.values():
        event = normalize_privilege_event(records)

        if event is not None:
            events.append(event)

    return events


def parse_file(input_path, output_path):
    """Parse a raw Auditd privilege log and write normalized JSONL."""
    with open(input_path, "r", encoding="utf-8") as source:
        events = parse_lines(source)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as destination:
        for event in events:
            destination.write(json.dumps(event) + "\n")

    return {
        "events_parsed": len(events),
        "successful_events": sum(event["success"] for event in events),
        "failed_events": sum(not event["success"] for event in events),
        "capset_events": sum(event["syscall"] == "capset" for event in events),
        "output_file": str(output),
    }


if __name__ == "__main__":
    import argparse

    cli = argparse.ArgumentParser(
        description="Parse ADIS Auditd privilege events."
    )
    cli.add_argument("input", help="Raw Auditd privilege log")
    cli.add_argument("output", help="Output normalized JSONL file")
    args = cli.parse_args()

    print(json.dumps(parse_file(args.input, args.output), indent=2))
