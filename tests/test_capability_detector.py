from modules.privilege_escalation.capability_detector import (
    detect_capability_grants,
)


def make_event(serial, effective, auid=1000, success=True):
    return {
        "event_id": f"PRIV-AUDIT-{serial}",
        "timestamp": 1000 + serial,
        "pid": 500,
        "syscall": "capset",
        "success": success,
        "executable": "/usr/bin/example",
        "comm": "example",
        "identity_snapshot": {
            "auid": auid,
            "uid": 989,
            "euid": 989,
        },
        "capability_sets": {
            "permitted": "0x0",
            "effective": hex(effective),
            "inheritable": "0x0",
            "ambient": "0x0",
        },
    }


def test_detects_new_effective_sys_admin():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 21),
    ]

    findings = detect_capability_grants(events)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-002"
    assert findings[0]["evidence"]["gained_capabilities"] == {
        "effective": ["CAP_SYS_ADMIN"]
    }


def test_does_not_flag_unchanged_capabilities():
    events = [
        make_event(1, 1 << 21),
        make_event(2, 1 << 21),
    ]

    assert detect_capability_grants(events) == []


def test_does_not_flag_capability_removal():
    events = [
        make_event(1, 1 << 21),
        make_event(2, 0),
    ]

    assert detect_capability_grants(events) == []


def test_ignores_failed_capset():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 21, success=False),
    ]

    assert detect_capability_grants(events) == []


def test_does_not_flag_first_observed_capset():
    events = [
        make_event(1, 1 << 21),
    ]

    assert detect_capability_grants(events) == []


def test_ignores_new_non_sensitive_capability():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 0),
    ]

    assert detect_capability_grants(events) == []


def test_detects_new_effective_setpcap():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 8),
    ]

    findings = detect_capability_grants(events)

    assert len(findings) == 1
    assert findings[0]["evidence"]["gained_capabilities"] == {
        "effective": ["CAP_SETPCAP"]
    }


def test_unknown_auid_reduces_confidence():
    events = [
        make_event(1, 0, auid=None),
        make_event(2, 1 << 21, auid=None),
    ]

    findings = detect_capability_grants(events)

    assert len(findings) == 1
    assert findings[0]["confidence"] == 0.60


def test_attaches_process_context_before_and_after_capability_grant():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 21),
    ]

    process_events = [
        {
            "event_id": "PROCESS-BEFORE",
            "timestamp": 1001.9,
            "pid": 500,
            "executable": "/usr/bin/systemd-executor",
            "command_line": "systemd-executor --deserialize",
            "ppid": 1,
            "comm": "systemd-executor",
        },
        {
            "event_id": "PROCESS-AFTER",
            "timestamp": 1002.1,
            "pid": 500,
            "executable": "/usr/bin/example",
            "command_line": "/usr/bin/example run",
            "ppid": 1,
            "comm": "example",
        },
    ]

    findings = detect_capability_grants(events, process_events)

    assert len(findings) == 1

    context = findings[0]["evidence"]["process_context"]

    assert context["before"]["event_id"] == "PROCESS-BEFORE"
    assert context["after"]["event_id"] == "PROCESS-AFTER"


def test_capability_context_ignores_different_pid():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 21),
    ]

    process_events = [
        {
            "event_id": "OTHER-PROCESS",
            "timestamp": 1002.1,
            "pid": 999,
            "executable": "/usr/bin/example",
            "command_line": "/usr/bin/example run",
            "ppid": 1,
            "comm": "example",
        },
    ]

    findings = detect_capability_grants(events, process_events)

    context = findings[0]["evidence"]["process_context"]

    assert context["before"] is None
    assert context["after"] is None


def test_capability_context_ignores_events_outside_time_window():
    events = [
        make_event(1, 0),
        make_event(2, 1 << 21),
    ]

    process_events = [
        {
            "event_id": "TOO-EARLY",
            "timestamp": 996.0,
            "pid": 500,
            "executable": "/usr/bin/example",
            "command_line": "/usr/bin/example old",
            "ppid": 1,
            "comm": "example",
        },
        {
            "event_id": "TOO-LATE",
            "timestamp": 1008.0,
            "pid": 500,
            "executable": "/usr/bin/example",
            "command_line": "/usr/bin/example later",
            "ppid": 1,
            "comm": "example",
        },
    ]

    findings = detect_capability_grants(events, process_events)

    context = findings[0]["evidence"]["process_context"]

    assert context["before"] is None
    assert context["after"] is None
