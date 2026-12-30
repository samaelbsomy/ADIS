from collectors.linux_live_collector import (
    audit_group_envelopes,
    file_event_envelopes,
    parse_conntrack_line,
    parse_journal_auth_record,
)
from collectors.auditd_parser import parse_record
from modules.authentication_attacks.parser import parse_line as parse_auth_line


def test_audit_exec_record_is_routed_to_process():
    line = (
        'type=SYSCALL msg=audit(1700000000.100:3405): '
        'arch=c000003e syscall=59 success=yes exit=0 '
        'a0=55a1 items=1 ppid=1200 pid=1234 auid=1000 '
        'uid=1000 gid=1000 euid=1000 comm="ls" '
        'exe="/usr/bin/ls" key="adis_exec"'
    )

    envelopes = audit_group_envelopes([parse_record(line)])

    assert len(envelopes) == 1
    assert envelopes[0]["source"] == "process"
    assert envelopes[0]["event"]["event_id"] == "AUDIT-3405"


def test_audit_privilege_record_is_routed_to_privilege():
    line = (
        'type=SYSCALL msg=audit(1700000000.100:3410): '
        'arch=c000003e syscall=105 success=yes exit=0 '
        'pid=1234 ppid=1200 auid=1000 uid=1000 gid=1000 '
        'euid=0 comm="sudo" exe="/usr/bin/sudo" key="adis_priv"'
    )

    envelopes = audit_group_envelopes([parse_record(line)])

    assert len(envelopes) == 1
    assert envelopes[0]["source"] == "privilege"
    assert envelopes[0]["event"]["syscall"] == "setuid"


def test_audit_lifecycle_record_is_routed_to_lifecycle():
    line = (
        'type=SYSCALL msg=audit(1700000000.100:3412): '
        'arch=c000003e syscall=57 success=yes exit=1235 '
        'pid=1234 ppid=1200 auid=1000 uid=1000 gid=1000 '
        'comm="bash" exe="/usr/bin/bash" key="adis_lifecycle"'
    )

    envelopes = audit_group_envelopes([parse_record(line)])

    assert len(envelopes) == 1
    assert envelopes[0]["source"] == "lifecycle"
    assert envelopes[0]["event"]["child_task_id"] == 1235


def test_auth_log_line_is_recognized():
    event = parse_auth_line(
        "Dec 30 06:31:00 ubuntu sshd[123]: "
        "Failed password for invalid user admin from 192.0.2.1 port 22 ssh2"
    )

    assert event["event_type"] == "authentication_failure"
    assert event["username"] == "admin"
    assert event["source_ip"] == "192.0.2.1"


def test_journald_auth_record_is_recognized():
    line = (
        '{"__REALTIME_TIMESTAMP":"1798619460000000",'
        '"_HOSTNAME":"ubuntu","_PID":"123",'
        '"SYSLOG_IDENTIFIER":"sshd",'
        '"MESSAGE":"Failed password for invalid user admin from 192.0.2.1 port 22 ssh2"}'
    )

    event = parse_journal_auth_record(line)

    assert event["event_type"] == "authentication_failure"
    assert event["source"] == "journald"
    assert event["source_ip"] == "192.0.2.1"


def test_conntrack_line_becomes_network_event():
    envelope = parse_conntrack_line(
        "[NEW] tcp 6 120 SYN_SENT src=192.0.2.10 dst=198.51.100.20 "
        "sport=45000 dport=443 [UNREPLIED] src=198.51.100.20 "
        "dst=192.0.2.10 sport=443 dport=45000",
        local_ips={"192.0.2.10"},
    )

    assert envelope["source"] == "network"
    assert envelope["event"]["direction"] == "outbound"
    assert envelope["event"]["source_port"] == 45000
    assert envelope["event"]["destination_port"] == 443
    assert envelope["event"]["connection_status"] == "attempted"


def test_conntrack_ignores_unrecognized_lines():
    assert parse_conntrack_line("unrelated line") is None


def test_systemd_file_event_routes_to_file_and_persistence():
    envelopes = file_event_envelopes(
        "created", "/etc/systemd/system/adis-review.service"
    )

    assert [item["source"] for item in envelopes] == [
        "file_activity", "persistence"
    ]
    assert envelopes[0]["event"]["operation"] == "create"
    assert envelopes[1]["event"]["event"] == "service_created"
    assert envelopes[1]["event"]["authorized"] is None


def test_other_file_event_only_routes_to_file_activity():
    envelopes = file_event_envelopes("modified", "/tmp/adis-example.txt")

    assert len(envelopes) == 1
    assert envelopes[0]["source"] == "file_activity"
    assert envelopes[0]["event"]["event_type"] == "file_modified"
