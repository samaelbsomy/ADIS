import unittest

from modules.privilege_escalation.parser import parse_lines


class PrivilegeParserTests(unittest.TestCase):

    def test_setresuid_arguments_are_parsed(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:5001): '
            'arch=c000003e syscall=117 success=yes exit=0 '
            'a0=ffffffff a1=3e8 a2=ffffffff '
            'pid=1234 ppid=1000 auid=1000 uid=1000 gid=1000 '
            'euid=1000 suid=1000 fsuid=1000 egid=1000 '
            'sgid=1000 fsgid=1000 comm="test" '
            'exe="/usr/bin/test" key="adis_priv" '
            'SYSCALL=setresuid',
        ]

        event = parse_lines(records)[0]

        self.assertEqual(event["syscall"], "setresuid")
        self.assertEqual(event["requested_ids"]["ruid"], None)
        self.assertEqual(event["requested_ids"]["euid"], 1000)
        self.assertEqual(event["requested_ids"]["suid"], None)

    def test_capset_records_are_grouped(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:5002): '
            'arch=c000003e syscall=126 success=yes exit=0 '
            'pid=1234 ppid=1000 auid=1000 uid=1000 gid=1000 '
            'euid=1000 comm="test" exe="/usr/bin/test" '
            'key="adis_priv" SYSCALL=capset',

            'type=CAPSET msg=audit(1700000000.100:5002): '
            'pid=1234 cap_pi=0 cap_pp=0000000000040000 '
            'cap_pe=0000000000040000 cap_pa=0',
        ]

        event = parse_lines(records)[0]

        self.assertEqual(event["syscall"], "capset")
        self.assertEqual(
            event["capability_sets"]["effective"],
            "0000000000040000"
        )
        self.assertEqual(
            event["capability_sets"]["permitted"],
            "0000000000040000"
        )

    def test_failed_privilege_change_is_preserved(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:5003): '
            'arch=c000003e syscall=105 success=no exit=-1 '
            'pid=1234 uid=1000 gid=1000 euid=1000 '
            'comm="test" exe="/usr/bin/test" '
            'key="adis_priv" SYSCALL=setuid',
        ]

        event = parse_lines(records)[0]

        self.assertFalse(event["success"])
        self.assertEqual(event["syscall_result"], -1)

    def test_unrelated_audit_key_is_ignored(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:5004): '
            'arch=c000003e syscall=105 success=yes exit=0 '
            'pid=1234 uid=1000 gid=1000 euid=1000 '
            'comm="test" exe="/usr/bin/test" key="adis_exec" '
            'SYSCALL=setuid',
        ]

        self.assertEqual(parse_lines(records), [])

    def test_unknown_auid_is_none(self):
        records = [
            'type=SYSCALL msg=audit(1700000000.100:5005): '
            'arch=c000003e syscall=126 success=yes exit=0 '
            'pid=1234 uid=0 gid=0 euid=0 auid=4294967295 '
            'comm="test" exe="/usr/bin/test" '
            'key="adis_priv" SYSCALL=capset',
            'type=CAPSET msg=audit(1700000000.100:5005): '
            'pid=1234 cap_pi=0 cap_pp=0 cap_pe=0 cap_pa=0',
        ]

        event = parse_lines(records)[0]

        self.assertIsNone(event["identity_snapshot"]["auid"])


if __name__ == "__main__":
    unittest.main()
