import json
import re
import shlex
from pathlib import Path


EVENT_PATTERN = re.compile(
    r"msg=audit\((?P<timestamp>[0-9.]+):(?P<serial>\d+)\)"
)



def parse_record(line):
    match = EVENT_PATTERN.search(line)

    if not match:
        return None

    fields = {}

    pattern = re.compile(
        r'([A-Za-z_][A-Za-z0-9_]*)=("((?:\\.|[^"])*)"|[^\s]+)'
    )

    for item in pattern.finditer(line):
        key = item.group(1)
        value = item.group(2)

        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]

        fields[key] = value

    record_type = fields.get("type")

    if not record_type:
        return None

    return {
        "serial": match.group("serial"),
        "timestamp": float(match.group("timestamp")),
        "record_type": record_type,
        "fields": fields,
    }



def decode_audit_argument(value):
    """
    Decode hexadecimal EXECVE arguments when they represent
    printable UTF-8 text. Keep ordinary arguments unchanged.
    """
    if value and len(value) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", value):
        try:
            decoded = bytes.fromhex(value).decode("utf-8")
            if decoded.isprintable() or decoded == "":
                return decoded
        except (ValueError, UnicodeDecodeError):
            pass

    return value


def collect_arguments(records):
    """
    Prefer EXECVE arguments because they represent the actual
    arguments passed to the executed program.
    Use PROCTITLE only as a fallback.
    """
    arguments = {}

    for record in records:
        if record["record_type"] != "EXECVE":
            continue

        for key, value in record["fields"].items():
            match = re.fullmatch(r"a(\d+)", key)

            if match:
                index = int(match.group(1))
                arguments[index] = decode_audit_argument(value)

    if arguments:
        return [arguments[index] for index in sorted(arguments)]

    for record in records:
        if record["record_type"] != "PROCTITLE":
            continue

        encoded = record["fields"].get("proctitle", "")

        if encoded and re.fullmatch(r"[0-9a-fA-F]+", encoded) and len(encoded) % 2 == 0:
            try:
                decoded = bytes.fromhex(encoded)
                return [
                    argument.decode("utf-8")
                    for argument in decoded.rstrip(b"\x00").split(b"\x00")
                ]
            except (ValueError, UnicodeDecodeError):
                pass

    return []


def collect_proctitle(records):
    """
    Extract PROCTITLE independently from EXECVE arguments.
    """
    for record in records:
        if record["record_type"] != "PROCTITLE":
            continue

        encoded = record["fields"].get("proctitle", "")

        if encoded and re.fullmatch(r"[0-9a-fA-F]+", encoded) and len(encoded) % 2 == 0:
            try:
                decoded = bytes.fromhex(encoded)
                arguments = decoded.rstrip(b"\x00").split(b"\x00")
                return [
                    argument.decode("utf-8")
                    for argument in arguments
                ]
            except (ValueError, UnicodeDecodeError):
                pass

    return []


def collect_file_capabilities(records):
    """
    Extract file capability information recorded by Auditd.
    """
    for record in records:
        if record["record_type"] != "BPRM_FCAPS":
            continue

        fields = record["fields"]

        return {
            "file_permitted": fields.get("fp"),
            "file_inheritable": fields.get("fi"),
            "file_effective": fields.get("fe"),
            "file_version": fields.get("fver"),
            "permitted_after_exec": fields.get("pp"),
            "inheritable_after_exec": fields.get("pi"),
            "effective_after_exec": fields.get("pe"),
            "ambient_after_exec": fields.get("pa"),
        }

    return None


def normalize_event(records):
    syscall_records = [
        record for record in records
        if record["record_type"] == "SYSCALL"
    ]

    if not syscall_records:
        return None

    syscall = syscall_records[0]
    fields = syscall["fields"]

    if fields.get("key") != "adis_exec":
        return None

    success = fields.get("success") == "yes"

    argv = collect_arguments(records)
    proctitle_argv = collect_proctitle(records)
    file_capabilities = collect_file_capabilities(records)

    executable = fields.get("exe", "")

    if not executable:
        for record in records:
            if record["record_type"] != "PATH":
                continue

            name = record["fields"].get("name", "")
            if name.startswith("/"):
                executable = name
                break

    if not executable:
        return None

    serial = syscall["serial"]
    timestamp = syscall["timestamp"]

    return {
        "event_id": f"AUDIT-{serial}",
        "timestamp": timestamp,
        "pid": int(fields.get("pid", 0)),
        "ppid": int(fields.get("ppid", 0)),
        "uid": int(fields.get("uid", 0)),
        "euid": int(fields.get("euid", 0)),
        "suid": int(fields["suid"]) if "suid" in fields else None,
        "fsuid": int(fields["fsuid"]) if "fsuid" in fields else None,

        "gid": int(fields.get("gid", 0)),
        "egid": int(fields["egid"]) if "egid" in fields else None,
        "sgid": int(fields["sgid"]) if "sgid" in fields else None,
        "fsgid": int(fields["fsgid"]) if "fsgid" in fields else None,

        "auid": int(fields["auid"]) if "auid" in fields else None,
        "tty": fields.get("tty"),
        "session_id": int(fields["ses"]) if fields.get("ses", "").isdigit() else None,
        "executable": executable,
        "file_capabilities": file_capabilities,
        "comm": fields.get("comm", ""),
        "argv": argv,
        "proctitle": shlex.join(proctitle_argv) if proctitle_argv else None,
        "command_line": shlex.join(argv) if argv else executable,
        "execution_status": "success" if success else "failed",
        "exit_code": int(fields.get("exit", 0)),
        "source": "auditd",
    }


def parse_lines(lines):
    grouped = {}

    for line in lines:
        record = parse_record(line)

        if record is None:
            continue

        grouped.setdefault(record["serial"], []).append(record)

    events = []

    for serial, records in grouped.items():
        event = normalize_event(records)

        if event is not None:
            events.append(event)

    return events


def parse_file(input_path, output_path):
    with open(input_path, "r", encoding="utf-8") as source:
        events = parse_lines(source)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as destination:
        for event in events:
            destination.write(json.dumps(event) + "\n")

    return {
        "events_parsed": len(events),
        "successful_events": sum(
            event["execution_status"] == "success"
            for event in events
        ),
        "failed_events": sum(
            event["execution_status"] == "failed"
            for event in events
        ),
        "output_file": str(output),
    }


CLONE_FLAGS = {
    0x00000100: "CLONE_VM",
    0x00000200: "CLONE_FS",
    0x00000400: "CLONE_FILES",
    0x00000800: "CLONE_SIGHAND",
    0x00001000: "CLONE_PIDFD",
    0x00002000: "CLONE_PTRACE",
    0x00004000: "CLONE_VFORK",
    0x00008000: "CLONE_PARENT",
    0x00010000: "CLONE_THREAD",
    0x00020000: "CLONE_NEWNS",
    0x00040000: "CLONE_SYSVSEM",
    0x00080000: "CLONE_SETTLS",
    0x00100000: "CLONE_PARENT_SETTID",
    0x00200000: "CLONE_CHILD_CLEARTID",
    0x00400000: "CLONE_DETACHED",
    0x00800000: "CLONE_UNTRACED",
    0x01000000: "CLONE_CHILD_SETTID",
    0x02000000: "CLONE_NEWCGROUP",
    0x04000000: "CLONE_NEWUTS",
    0x08000000: "CLONE_NEWIPC",
    0x10000000: "CLONE_NEWUSER",
    0x20000000: "CLONE_NEWPID",
    0x40000000: "CLONE_NEWNET",
}


def parse_clone_flags(value):
    if not isinstance(value, str):
        return None

    try:
        mask = int(value, 16) if not value.lower().startswith("0x") else int(value, 0)
    except ValueError:
        return None

    return [
        name
        for bit, name in CLONE_FLAGS.items()
        if mask & bit
    ]


def normalize_lifecycle_event(records):
    syscall_record = next(
        (
            record for record in records
            if record["record_type"] == "SYSCALL"
        ),
        None,
    )

    if syscall_record is None:
        return None

    fields = syscall_record["fields"]

    if fields.get("key") != "adis_lifecycle":
        return None

    syscall = fields.get("syscall")

    syscall_names_x86_64 = {
        "56": "clone",
        "57": "fork",
        "58": "vfork",
        "435": "clone3",
    }

    if syscall is not None and syscall.isdigit():
        if fields.get("arch") != "c000003e":
            return None
        syscall = syscall_names_x86_64.get(syscall)

    if syscall not in {"fork", "vfork", "clone", "clone3"}:
        return None

    success = fields.get("success") == "yes"

    try:
        parent_pid = int(fields["pid"])
    except (KeyError, TypeError, ValueError):
        return None

    child_pid = None

    if success:
        try:
            child_pid = int(fields["exit"])
        except (KeyError, TypeError, ValueError):
            return None

        if child_pid <= 0:
            return None

    clone_flags = None

    if syscall == "clone":
        clone_flags = parse_clone_flags(fields.get("a0"))

    if syscall in {"fork", "vfork"}:
        creation_type = "process"
    elif syscall == "clone" and clone_flags is not None:
        creation_type = (
            "thread"
            if "CLONE_THREAD" in clone_flags
            else "process"
        )
    else:
        creation_type = "unknown"

    return {
        "event_id": f"LIFECYCLE-{syscall_record['serial']}",
        "timestamp": syscall_record["timestamp"],
        "parent_task_id": parent_pid,
        "child_task_id": child_pid,
        "parent_executable": fields.get("exe"),
        "parent_comm": fields.get("comm"),
        "auid": fields.get("auid"),
        "session_id": fields.get("ses"),
        "architecture": fields.get("arch"),
        "syscall": syscall,
        "creation_type": creation_type,
        "clone_flags": clone_flags,
        "success": success,
        "source": "auditd",
    }


def parse_lifecycle_lines(lines):
    grouped = {}

    for line in lines:
        record = parse_record(line)

        if record is None:
            continue

        grouped.setdefault(record["serial"], []).append(record)

    events = []

    for records in grouped.values():
        event = normalize_lifecycle_event(records)

        if event is not None:
            events.append(event)

    return sorted(
        events,
        key=lambda event: (event["timestamp"], event["event_id"]),
    )
