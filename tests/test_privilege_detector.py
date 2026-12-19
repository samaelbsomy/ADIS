from modules.privilege_escalation.detector import detect


def make_event(
    event_id,
    pid,
    euid,
    auid=1000,
    syscall="setresuid",
    requested_euid=None,
    executable="/tmp/test-program",
    success=True,
):
    requested_ids = {}

    if syscall == "setuid":
        requested_ids["uid"] = requested_euid
    elif syscall in {"setreuid", "setresuid"}:
        requested_ids["euid"] = requested_euid

    return {
        "event_id": event_id,
        "timestamp": int(event_id.split("-")[-1]),
        "pid": pid,
        "success": success,
        "syscall": syscall,
        "identity_snapshot": {
            "euid": euid,
            "auid": auid,
            "tty": "pts1",
            "session_id": 3,
        },
        "requested_ids": requested_ids,
        "executable": executable,
        "comm": "test-program",
        "proctitle": "test-program",
    }


def test_detects_non_root_to_root_transition():
    events = [
        make_event("PRIV-AUDIT-1", 100, 1000),
        make_event("PRIV-AUDIT-2", 100, 0, requested_euid=0),
    ]

    findings = detect(events)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-001"
    assert findings[0]["evidence"]["previous_euid"] == 1000
    assert findings[0]["evidence"]["current_euid"] == 0


def test_does_not_flag_verified_interactive_sudo():
    events = [
        make_event(
            "PRIV-AUDIT-1",
            200,
            1000,
            executable="/usr/bin/sudo",
        ),
        make_event(
            "PRIV-AUDIT-2",
            200,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-100",
        "timestamp": 1,
        "pid": 200,
        "executable": "/usr/bin/sudo",
        "command_line": "sudo id",
    }]

    assert detect(events, process_events) == []


def test_flags_sudo_without_verified_execution_context():
    events = [
        make_event(
            "PRIV-AUDIT-1",
            201,
            1000,
            executable="/usr/bin/sudo",
        ),
        make_event(
            "PRIV-AUDIT-2",
            201,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    findings = detect(events)

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"


def test_does_not_flag_gid_change():
    events = [
        make_event(
            "PRIV-AUDIT-1",
            300,
            1000,
            syscall="setresgid",
        ),
        make_event(
            "PRIV-AUDIT-2",
            300,
            1000,
            syscall="setresgid",
        ),
    ]

    assert detect(events) == []


def test_does_not_flag_failed_transition():
    events = [
        make_event("PRIV-AUDIT-1", 400, 1000),
        make_event(
            "PRIV-AUDIT-2",
            400,
            1000,
            requested_euid=0,
            success=False,
        ),
    ]

    assert detect(events) == []


def test_does_not_flag_when_previous_identity_is_unknown():
    events = [
        make_event(
            "PRIV-AUDIT-1",
            500,
            0,
            requested_euid=0,
        ),
    ]

    assert detect(events) == []


def test_does_not_flag_unknown_login_identity():
    events = [
        make_event("PRIV-AUDIT-1", 600, 1000, auid=None),
        make_event(
            "PRIV-AUDIT-2",
            600,
            0,
            auid=None,
            requested_euid=0,
        ),
    ]

    assert detect(events) == []


def test_process_context_is_attached_to_finding():
    privilege_events = [
        make_event("PRIV-AUDIT-1", 700, 1000),
        make_event(
            "PRIV-AUDIT-2",
            700,
            0,
            requested_euid=0,
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-100",
        "timestamp": 1,
        "pid": 700,
        "ppid": 500,
        "executable": "/tmp/test-program",
        "command_line": "/tmp/test-program --test",
        "comm": "test-program",
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1

    context = findings[0]["evidence"]["process_context"]

    assert context["pid"] == 700
    assert context["command_line"] == "/tmp/test-program --test"


def test_process_context_ignores_events_after_privilege_event():
    privilege_events = [
        make_event("PRIV-AUDIT-1", 701, 1000),
        make_event(
            "PRIV-AUDIT-2",
            701,
            0,
            requested_euid=0,
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-101",
        "timestamp": 999999,
        "pid": 701,
        "executable": "/tmp/test-program",
        "command_line": "/tmp/test-program",
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1
    assert findings[0]["evidence"]["process_context"] is None


def test_process_context_ignores_different_executable():
    privilege_events = [
        make_event("PRIV-AUDIT-1", 702, 1000),
        make_event(
            "PRIV-AUDIT-2",
            702,
            0,
            requested_euid=0,
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-102",
        "timestamp": 1,
        "pid": 702,
        "executable": "/usr/bin/other-program",
        "command_line": "other-program",
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1
    assert findings[0]["evidence"]["process_context"] is None


def test_flags_non_sudo_root_transition_with_process_context():
    privilege_events = [
        make_event(
            "PRIV-AUDIT-800",
            800,
            1000,
            executable="/tmp/suspicious-program",
        ),
        make_event(
            "PRIV-AUDIT-801",
            800,
            0,
            requested_euid=0,
            executable="/tmp/suspicious-program",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-800",
        "timestamp": 800,
        "pid": 800,
        "ppid": 500,
        "executable": "/tmp/suspicious-program",
        "command_line": "/tmp/suspicious-program --test",
        "comm": "suspicious-program",
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1

    finding = findings[0]

    assert finding["severity"] == "high"
    assert finding["confidence"] == 0.85
    assert finding["evidence"]["previous_euid"] == 1000
    assert finding["evidence"]["current_euid"] == 0

    context = finding["evidence"]["process_context"]

    assert context is not None
    assert context["pid"] == 800
    assert context["executable"] == "/tmp/suspicious-program"


def test_verified_post_sudo_execution_is_accepted():
    privilege_events = [
        make_event("PRIV-AUDIT-1000", 1000, 1000, executable="/usr/bin/sudo"),
        make_event(
            "PRIV-AUDIT-1001",
            1000,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-1002",
        "timestamp": 1002,
        "pid": 1000,
        "executable": "/usr/bin/ausearch",
        "command_line": "ausearch -a 1234 --raw",
        "euid": 0,
        "auid": 1000,
    }]

    assert detect(privilege_events, process_events) == []


def test_post_sudo_context_requires_matching_auid():
    privilege_events = [
        make_event("PRIV-AUDIT-1100", 1100, 1000, executable="/usr/bin/sudo"),
        make_event(
            "PRIV-AUDIT-1101",
            1100,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-1102",
        "timestamp": 1102,
        "pid": 1100,
        "executable": "/usr/bin/ausearch",
        "command_line": "ausearch --raw",
        "euid": 0,
        "auid": 2000,
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"


def test_post_sudo_context_requires_root_euid():
    privilege_events = [
        make_event("PRIV-AUDIT-1200", 1200, 1000, executable="/usr/bin/sudo"),
        make_event(
            "PRIV-AUDIT-1201",
            1200,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-1202",
        "timestamp": 1202,
        "pid": 1200,
        "executable": "/usr/bin/ausearch",
        "command_line": "ausearch --raw",
        "euid": 1000,
        "auid": 1000,
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1


def test_post_sudo_context_outside_time_window_is_rejected():
    privilege_events = [
        make_event("PRIV-AUDIT-1300", 1300, 1000, executable="/usr/bin/sudo"),
        make_event(
            "PRIV-AUDIT-1301",
            1300,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-1302",
        "timestamp": 1303,
        "pid": 1300,
        "executable": "/usr/bin/ausearch",
        "command_line": "ausearch --raw",
        "euid": 0,
        "auid": 1000,
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1


def test_post_sudo_context_requires_same_pid():
    privilege_events = [
        make_event("PRIV-AUDIT-1400", 1400, 1000, executable="/usr/bin/sudo"),
        make_event(
            "PRIV-AUDIT-1401",
            1400,
            0,
            requested_euid=0,
            executable="/usr/bin/sudo",
        ),
    ]

    process_events = [{
        "event_id": "AUDIT-1402",
        "timestamp": 1402,
        "pid": 9999,
        "executable": "/usr/bin/ausearch",
        "command_line": "ausearch --raw",
        "euid": 0,
        "auid": 1000,
    }]

    findings = detect(privilege_events, process_events)

    assert len(findings) == 1


def test_pid_with_missing_timestamp_is_excluded_from_transition_tracking():
    baseline = make_event("PRIV-AUDIT-2000", 2000, 1000)

    malformed = make_event(
        "PRIV-AUDIT-2001",
        2000,
        0,
        requested_euid=0,
    )
    malformed.pop("timestamp")

    later = make_event(
        "PRIV-AUDIT-2002",
        2000,
        0,
        requested_euid=0,
    )

    assert detect([baseline, malformed, later]) == []


def test_pid_reuse_across_audit_sessions_does_not_reuse_old_euid_state():
    old_process_event = make_event(
        "PRIV-AUDIT-2100",
        2100,
        1000,
    )

    new_process_event = make_event(
        "PRIV-AUDIT-2101",
        2100,
        0,
        requested_euid=0,
    )
    new_process_event["identity_snapshot"]["session_id"] = 4

    assert detect([old_process_event, new_process_event]) == []
