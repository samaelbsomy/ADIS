import os

from modules.privilege_escalation.privileged_execution_detector import (
    detect_privileged_executions,
)


def make_event(path, status="success"):
    return {
        "event_id": "AUDIT-TEST-1",
        "execution_status": status,
        "executable": str(path),
        "command_line": str(path),
        "comm": path.name,
        "identity_snapshot": {
            "uid": 1000,
            "euid": 1000,
            "auid": 1000,
        },
    }


def test_detects_untrusted_suid_executable(tmp_path):
    executable = tmp_path / "suid-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o4755)

    findings = detect_privileged_executions(
        [make_event(executable)]
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-003"
    assert "SUID" in findings[0]["evidence"]["privilege_types"]


def test_detects_untrusted_sgid_executable(tmp_path):
    executable = tmp_path / "sgid-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o2755)

    findings = detect_privileged_executions(
        [make_event(executable)]
    )

    assert len(findings) == 1
    assert "SGID" in findings[0]["evidence"]["privilege_types"]


def test_ignores_regular_executable(tmp_path):
    executable = tmp_path / "normal-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)

    findings = detect_privileged_executions(
        [make_event(executable)]
    )

    assert findings == []


def test_ignores_failed_execution(tmp_path):
    executable = tmp_path / "suid-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o4755)

    findings = detect_privileged_executions(
        [make_event(executable, status="failed")]
    )

    assert findings == []


def test_ignores_trusted_suid_executable(tmp_path):
    executable = tmp_path / "trusted-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o4755)

    findings = detect_privileged_executions(
        [make_event(executable)],
        trusted_executables={str(executable)},
    )

    assert findings == []


def test_ignores_missing_executable(tmp_path):
    executable = tmp_path / "missing-program"

    findings = detect_privileged_executions(
        [make_event(executable)]
    )

    assert findings == []


def test_detects_file_capability_metadata(tmp_path, monkeypatch):
    executable = tmp_path / "cap-program"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)

    monkeypatch.setattr(
        os,
        "getxattr",
        lambda path, name: b"test-capability",
    )

    findings = detect_privileged_executions(
        [make_event(executable)]
    )

    assert len(findings) == 1
    assert (
        "FILE_CAPABILITIES"
        in findings[0]["evidence"]["privilege_types"]
    )


def test_detects_file_capabilities_from_auditd_event(tmp_path):
    executable = tmp_path / "audit-cap-program"
    executable.write_text("#!/bin/sh\\nexit 0\\n")
    executable.chmod(0o755)

    event = make_event(executable)
    event["file_capabilities"] = {
        "file_permitted": "net_raw",
        "file_inheritable": "none",
        "file_effective": "1",
        "file_version": "2",
        "permitted_after_exec": "net_raw",
        "inheritable_after_exec": "none",
        "effective_after_exec": "net_raw",
        "ambient_after_exec": "none",
    }

    findings = detect_privileged_executions(
        [event],
        trusted_executables=set(),
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "PRIV-003"
    assert "FILE_CAPABILITIES" in findings[0]["evidence"]["privilege_types"]
    assert findings[0]["evidence"]["capability_evidence_source"] == "auditd"
    assert findings[0]["evidence"]["audit_file_capabilities"]["file_permitted"] == "net_raw"
