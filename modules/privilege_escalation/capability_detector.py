CAPABILITY_NAMES = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE",
    11: "CAP_NET_BROADCAST",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    14: "CAP_IPC_LOCK",
    15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    20: "CAP_SYS_PACCT",
    21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME",
    26: "CAP_SYS_TTY_CONFIG",
    27: "CAP_MKNOD",
    28: "CAP_LEASE",
    29: "CAP_AUDIT_WRITE",
    30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP",
    32: "CAP_MAC_OVERRIDE",
    33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG",
    35: "CAP_WAKE_ALARM",
    36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ",
    38: "CAP_PERFMON",
    39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}

SENSITIVE_CAPABILITIES = {
    8, 12, 16, 17, 19, 21, 22, 25, 30, 33, 39, 40
}

CAPABILITY_SETS = (
    "permitted",
    "effective",
    "inheritable",
    "ambient",
)


def parse_capability_mask(value):
    if not isinstance(value, str) or not value:
        return None

    try:
        return int(value, 16)
    except ValueError:
        return None


def get_sort_key(event):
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



def find_capability_process_context(privilege_event, process_events):
    try:
        privilege_time = float(privilege_event.get("timestamp"))
    except (TypeError, ValueError):
        return {"before": None, "after": None}

    privilege_pid = privilege_event.get("pid")

    if privilege_pid is None:
        return {"before": None, "after": None}

    before = []
    after = []

    for process_event in process_events:
        if process_event.get("pid") != privilege_pid:
            continue

        try:
            process_time = float(process_event.get("timestamp"))
        except (TypeError, ValueError):
            continue

        difference = process_time - privilege_time

        if abs(difference) > 5.0:
            continue

        context = {
            "event_id": process_event.get("event_id"),
            "timestamp": process_event.get("timestamp"),
            "executable": process_event.get("executable"),
            "command_line": process_event.get("command_line"),
            "ppid": process_event.get("ppid"),
            "comm": process_event.get("comm"),
            "time_difference_seconds": round(difference, 6),
        }

        if difference <= 0:
            before.append((process_time, context))
        else:
            after.append((process_time, context))

    nearest_before = (
        max(before, key=lambda item: item[0])[1]
        if before else None
    )

    nearest_after = (
        min(after, key=lambda item: item[0])[1]
        if after else None
    )

    return {
        "before": nearest_before,
        "after": nearest_after,
    }

def detect_capability_grants(events, process_events=None):
    findings = []
    previous_sets_by_process = {}
    process_events = process_events or []

    for event in sorted(events, key=get_sort_key):
        if event.get("syscall") != "capset":
            continue

        if event.get("success") is not True:
            continue

        pid = event.get("pid")

        if pid is None:
            continue

        executable = event.get("executable")
        process_key = (pid, executable)

        raw_sets = event.get("capability_sets") or {}

        parser_fields = {
            "permitted": "cap_pp",
            "effective": "cap_pe",
            "inheritable": "cap_pi",
            "ambient": "cap_pa",
        }

        current_sets = {
            name: parse_capability_mask(
                raw_sets.get(parser_fields[name], raw_sets.get(name))
            )
            for name in CAPABILITY_SETS
        }

        if not any(value is not None for value in current_sets.values()):
            continue

        previous_sets = previous_sets_by_process.get(process_key)

        previous_sets_by_process[process_key] = current_sets

        if previous_sets is None:
            continue

        gained_capabilities = {}

        for set_name in CAPABILITY_SETS:
            current_mask = current_sets[set_name]
            previous_mask = previous_sets[set_name]

            if current_mask is None or previous_mask is None:
                continue

            newly_added = current_mask & ~previous_mask

            sensitive_ids = [
                capability_id
                for capability_id in SENSITIVE_CAPABILITIES
                if newly_added & (1 << capability_id)
            ]

            if sensitive_ids:
                gained_capabilities[set_name] = [
                    CAPABILITY_NAMES[capability_id]
                    for capability_id in sorted(sensitive_ids)
                ]

        if not gained_capabilities:
            continue

        identity = event.get("identity_snapshot") or {}
        process_context = find_capability_process_context(event, process_events)
        auid = identity.get("auid")
        euid = identity.get("euid")

        findings.append({
            "finding_id": f"PRIV-002-{event.get('event_id')}",
            "rule_id": "PRIV-002",
            "rule_name": "Unexpected Sensitive Capability Grant",
            "severity": (
                "high"
                if auid is not None and auid != 0 and euid != 0
                else "medium"
            ),
            "confidence": 0.80 if auid is not None else 0.60,
            "reason": (
                "A process acquired one or more sensitive Linux "
                "capabilities compared with its previous observed "
                "CAPSET state."
            ),
            "evidence": {
                "pid": pid,
                "auid": auid,
                "uid": identity.get("uid"),
                "euid": euid,
                "executable": executable,
                "comm": event.get("comm"),
                "gained_capabilities": gained_capabilities,
                "process_context": process_context,
                "previous_capability_sets": {
                    name: (
                        hex(value)
                        if value is not None
                        else None
                    )
                    for name, value in previous_sets.items()
                },
                "current_capability_sets": {
                    name: (
                        hex(value)
                        if value is not None
                        else None
                    )
                    for name, value in current_sets.items()
                },
            },
            "event_reference": event.get("event_id"),
        })

    return findings
