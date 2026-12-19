import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collectors"))

from auditd_parser import parse_lines, parse_lifecycle_lines


class AuditdParserTests(unittest.TestCase):

    def setUp(self):
        self.records = [
            'type=SYSCALL msg=audit(1700000000.100:3405): '
            'arch=c000003e syscall=59 success=yes exit=0 '
            'a0=55a1 items=1 ppid=1200 pid=1234 auid=1000 '
            'uid=1000 gid=1000 euid=1000 comm="ls" '
            'exe="/usr/bin/ls" key="adis_exec"',
            'type=EXECVE msg=audit(1700000000.100:3405): '
            'argc=3 a0="ls" a1="-la" a2="/home"',
            'type=CWD msg=audit(1700000000.100:3405): '
            'cwd="/home/sama"',
        ]

    def test_records_are_grouped_into_one_event(self):
        events = parse_lines(self.records)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_id"], "AUDIT-3405")

    def test_successful_execution_fields(self):
        event = parse_lines(self.records)[0]

        self.assertEqual(event["execution_status"], "success")
        self.assertEqual(event["executable"], "/usr/bin/ls")
        self.assertEqual(event["pid"], 1234)
        self.assertEqual(event["uid"], 1000)

    def test_privilege_identity_fields(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:3410): '
            'success=yes exit=0 ppid=1200 pid=1234 '
            'auid=1000 uid=1000 gid=1000 euid=0 '
            'suid=0 fsuid=0 egid=0 sgid=1000 fsgid=1000 '
            'tty=pts5 ses=3 comm="sudo" '
            'exe="/usr/bin/sudo" key="adis_exec"'
        ]

        event = parse_lines(records)[0]

        self.assertEqual(event["uid"], 1000)
        self.assertEqual(event["euid"], 0)
        self.assertEqual(event["auid"], 1000)
        self.assertEqual(event["suid"], 0)
        self.assertEqual(event["fsuid"], 0)
        self.assertEqual(event["gid"], 1000)
        self.assertEqual(event["egid"], 0)
        self.assertEqual(event["sgid"], 1000)
        self.assertEqual(event["fsgid"], 1000)
        self.assertEqual(event["tty"], "pts5")
        self.assertEqual(event["session_id"], 3)

    def test_arguments_are_extracted(self):
        event = parse_lines(self.records)[0]

        self.assertEqual(event["argv"], ["ls", "-la", "/home"])
        self.assertEqual(event["command_line"], "ls -la /home")

    def test_execve_arguments_take_priority_over_proctitle(self):
        records = [
            'type=SYSCALL msg=audit(1700000003.100:3411): '
            'success=yes exit=0 ppid=1200 pid=1237 '
            'auid=1000 uid=1000 gid=1000 euid=1000 '
            'comm="ls" exe="/usr/bin/ls" key="adis_exec"',
            'type=EXECVE msg=audit(1700000003.100:3411): '
            'argc=3 a0="ls" a1="-la" a2="/home"',
            'type=PROCTITLE msg=audit(1700000003.100:3411): '
            'proctitle=2f7573722f6c69622f73797374656d642f73797374656d642d6578656375746f72',
        ]

        event = parse_lines(records)[0]

        self.assertEqual(event["argv"], ["ls", "-la", "/home"])
        self.assertEqual(event["command_line"], "ls -la /home")
        self.assertEqual(
            event["proctitle"],
            "/usr/lib/systemd/systemd-executor"
        )

    def test_file_capabilities_are_extracted(self):
        records = [
            'type=SYSCALL msg=audit(1700000004.100:3412): '
            'success=yes exit=0 ppid=1200 pid=1238 '
            'auid=1000 uid=1000 gid=1000 euid=1000 '
            'comm="ping" exe="/usr/bin/ping" key="adis_exec"',
            'type=EXECVE msg=audit(1700000004.100:3412): '
            'argc=4 a0="ping" a1="-c" a2="1" a3="127.0.0.1"',
            'type=PATH msg=audit(1700000004.100:3412): '
            'item=0 name="/usr/bin/ping" cap_fp=net_raw cap_fi=none cap_fe=1',
            'type=BPRM_FCAPS msg=audit(1700000004.100:3412): '
            'fver=2 fp=net_raw fi=none fe=1 '
            'old_pp=none old_pi=none old_pe=none old_pa=none '
            'pp=net_raw pi=none pe=net_raw pa=none frootid=0',
        ]

        event = parse_lines(records)[0]

        self.assertEqual(event["executable"], "/usr/bin/ping")
        self.assertEqual(
            event["file_capabilities"],
            {
                "file_permitted": "net_raw",
                "file_inheritable": "none",
                "file_effective": "1",
                "file_version": "2",
                "permitted_after_exec": "net_raw",
                "inheritable_after_exec": "none",
                "effective_after_exec": "net_raw",
                "ambient_after_exec": "none",
            },
        )

    def test_failed_execution(self):
        failed = [
            'type=SYSCALL msg=audit(1700000001.100:3406): '
            'arch=c000003e syscall=59 success=no exit=-2 '
            'ppid=1200 pid=1235 auid=1000 uid=1000 gid=1000 '
            'euid=1000 comm="missing" exe="/usr/bin/missing" '
            'key="adis_exec"',
            'type=EXECVE msg=audit(1700000001.100:3406): '
            'argc=1 a0="/usr/bin/missing"',
        ]

        event = parse_lines(failed)[0]

        self.assertEqual(event["execution_status"], "failed")
        self.assertEqual(event["exit_code"], -2)

    def test_other_audit_keys_are_ignored(self):
        unrelated = [
            'type=SYSCALL msg=audit(1700000002.100:3407): '
            'success=yes exit=0 pid=1236 uid=1000 gid=1000 '
            'comm="ls" exe="/usr/bin/ls" key="other_key"'
        ]

        self.assertEqual(parse_lines(unrelated), [])

    def test_unrelated_lines_are_ignored(self):
        self.assertEqual(
            parse_lines(["this is not an audit record"]),
            []
        )


if __name__ == "__main__":
    unittest.main()


def make_lifecycle_record(serial, syscall, exit_value, arguments=""):
    return (
        f"type=SYSCALL msg=audit(1700000100.100:{serial}): "
        f"arch=c000003e syscall={syscall} success=yes "
        f"exit={exit_value} ppid=1200 pid=1234 "
        f"comm=\"parent\" exe=\"/usr/bin/parent\" "
        f"key=\"adis_lifecycle\" {arguments}"
    )


def test_lifecycle_parser_detects_fork():
    event = parse_lifecycle_lines([
        make_lifecycle_record(5001, "fork", 2001)
    ])[0]

    assert event["parent_task_id"] == 1234
    assert event["child_task_id"] == 2001
    assert event["creation_type"] == "process"
    assert event["success"] is True


def test_lifecycle_parser_detects_vfork():
    event = parse_lifecycle_lines([
        make_lifecycle_record(5002, "vfork", 2002)
    ])[0]

    assert event["syscall"] == "vfork"
    assert event["creation_type"] == "process"
    assert event["child_task_id"] == 2002


def test_lifecycle_parser_detects_clone_process():
    event = parse_lifecycle_lines([
        make_lifecycle_record(
            5003, "clone", 2003, "a0=0x100"
        )
    ])[0]

    assert event["creation_type"] == "process"
    assert "CLONE_VM" in event["clone_flags"]


def test_lifecycle_parser_detects_clone_thread():
    event = parse_lifecycle_lines([
        make_lifecycle_record(
            5004, "clone", 2004, "a0=0x10000"
        )
    ])[0]

    assert event["creation_type"] == "thread"
    assert "CLONE_THREAD" in event["clone_flags"]


def test_lifecycle_parser_keeps_clone3_type_unknown():
    event = parse_lifecycle_lines([
        make_lifecycle_record(5005, "clone3", 2005, "a0=0x7fff1234")
    ])[0]

    assert event["creation_type"] == "unknown"
    assert event["clone_flags"] is None


def test_lifecycle_parser_preserves_failed_creation():
    record = make_lifecycle_record(5006, "fork", -11)
    record = record.replace("success=yes", "success=no")

    event = parse_lifecycle_lines([record])[0]

    assert event["success"] is False
    assert event["child_task_id"] is None
    assert event["creation_type"] == "process"


def test_lifecycle_parser_ignores_unrelated_audit_key():
    record = make_lifecycle_record(5007, "fork", 2007)
    record = record.replace("adis_lifecycle", "other_key")

    assert parse_lifecycle_lines([record]) == []


def test_lifecycle_parser_ignores_invalid_child_pid():
    record = make_lifecycle_record(5008, "fork", 0)

    assert parse_lifecycle_lines([record]) == []


def test_lifecycle_parser_ignores_missing_parent_pid():
    record = make_lifecycle_record(5009, "fork", 2009)
    record = record.replace("pid=1234 ", "")

    assert parse_lifecycle_lines([record]) == []


def test_lifecycle_parser_maps_numeric_clone_syscall():
    record = make_lifecycle_record(5010, "56", 2010, "a0=1200011")

    event = parse_lifecycle_lines([record])[0]

    assert event["syscall"] == "clone"
    assert event["creation_type"] == "process"


def test_lifecycle_parser_maps_numeric_clone3_syscall():
    record = make_lifecycle_record(5011, "435", 2011)

    event = parse_lifecycle_lines([record])[0]

    assert event["syscall"] == "clone3"
    assert event["creation_type"] == "unknown"


def test_lifecycle_parser_maps_numeric_fork_syscall():
    record = make_lifecycle_record(5012, "57", 2012)

    event = parse_lifecycle_lines([record])[0]

    assert event["syscall"] == "fork"
    assert event["creation_type"] == "process"


def test_lifecycle_parser_maps_numeric_vfork_syscall():
    record = make_lifecycle_record(5013, "58", 2013)

    event = parse_lifecycle_lines([record])[0]

    assert event["syscall"] == "vfork"
    assert event["creation_type"] == "process"


def test_lifecycle_parser_rejects_unknown_architecture_for_numeric_syscall():
    record = make_lifecycle_record(5014, "56", 2014)
    record = record.replace("arch=c000003e", "arch=unknown")

    assert parse_lifecycle_lines([record]) == []
