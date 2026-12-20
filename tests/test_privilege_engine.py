from modules.privilege_escalation.engine import detect_all, process_file


def make_identity_event(event_id, timestamp, euid):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "pid": 100,
        "success": True,
        "syscall": "setresuid",
        "identity_snapshot": {
            "uid": 1000,
            "euid": euid,
            "auid": 1000,
            "tty": "pts1",
        },
        "requested_ids": {"euid": 0},
        "executable": "/tmp/suspicious",
        "comm": "suspicious",
    }


def make_capability_event(serial, effective):
    return {
        "event_id": f"PRIV-AUDIT-{serial}",
        "timestamp": 2000 + serial,
        "pid": 200,
        "success": True,
        "syscall": "capset",
        "executable": "/tmp/cap-test",
        "comm": "cap-test",
        "identity_snapshot": {
            "uid": 989,
            "euid": 989,
            "auid": 1000,
        },
        "capability_sets": {
            "permitted": "0x0",
            "effective": hex(effective),
            "inheritable": "0x0",
            "ambient": "0x0",
        },
    }


def test_engine_combines_both_detection_rules():
    events = [
        make_identity_event("PRIV-AUDIT-1", 1000, 1000),
        make_identity_event("PRIV-AUDIT-2", 1001, 0),
        make_capability_event(3, 0),
        make_capability_event(4, 1 << 21),
    ]

    findings = detect_all(events)

    rule_ids = {finding["rule_id"] for finding in findings}

    assert "PRIV-001" in rule_ids
    assert "PRIV-002" in rule_ids


def test_engine_returns_empty_list_for_no_threats():
    events = [
        make_identity_event("PRIV-AUDIT-1", 1000, 1000),
        make_capability_event(2, 0),
    ]

    assert detect_all(events) == []


def test_engine_preserves_finding_evidence():
    events = [
        make_identity_event("PRIV-AUDIT-1", 1000, 1000),
        make_identity_event("PRIV-AUDIT-2", 1001, 0),
    ]

    findings = detect_all(events)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-001"
    assert findings[0]["evidence"]["previous_euid"] == 1000
    assert findings[0]["evidence"]["current_euid"] == 0


def test_engine_detects_privileged_executable_invocation(tmp_path):
    executable = tmp_path / "untrusted-suid-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o4755)

    process_event = {
        "event_id": "AUDIT-PRIV003-1",
        "timestamp": 3000,
        "execution_status": "success",
        "executable": str(executable),
        "command_line": str(executable),
        "comm": executable.name,
        "identity_snapshot": {
            "uid": 1000,
            "euid": 1000,
            "auid": 1000,
        },
    }

    findings = detect_all([], [process_event])

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-003"
    assert findings[0]["event_reference"] == "AUDIT-PRIV003-1"


def test_engine_reports_no_process_events_when_file_is_not_provided(tmp_path):
    privilege_file = tmp_path / "privileges.jsonl"
    privilege_file.write_text("", encoding="utf-8")

    result = process_file(
        privilege_file,
        tmp_path / "findings.jsonl",
    )

    assert result["process_events_file_provided"] is False
    assert result["process_events_available"] is False
    assert result["privileged_execution_detection_status"] == "no_process_events"


def test_engine_reports_empty_process_events_file(tmp_path):
    privilege_file = tmp_path / "privileges.jsonl"
    process_file_path = tmp_path / "processes.jsonl"

    privilege_file.write_text("", encoding="utf-8")
    process_file_path.write_text("", encoding="utf-8")

    result = process_file(
        privilege_file,
        tmp_path / "findings.jsonl",
        process_file_path,
    )

    assert result["process_events_file_provided"] is True
    assert result["process_events_available"] is False
    assert result["privileged_execution_detection_status"] == "empty_process_events"


def test_engine_reports_available_process_events(tmp_path):
    privilege_file = tmp_path / "privileges.jsonl"
    process_file_path = tmp_path / "processes.jsonl"

    privilege_file.write_text("", encoding="utf-8")
    process_file_path.write_text("{}\n", encoding="utf-8")

    result = process_file(
        privilege_file,
        tmp_path / "findings.jsonl",
        process_file_path,
    )

    assert result["process_events_file_provided"] is True
    assert result["process_events_available"] is True
    assert result["privileged_execution_detection_status"] == "ready"
