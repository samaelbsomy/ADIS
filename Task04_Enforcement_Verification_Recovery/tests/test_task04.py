import hashlib, json, stat
from types import SimpleNamespace
from adis_task04 import EnforcementVerifier, RecoveryManager, Task04Logger
from adis_task04.models import VerificationResult

def result(action, outcome="executed", target=None, details=None):
    return SimpleNamespace(finding_id="F-1", enforcement_id="ENF-1", action=action,
        outcome=outcome, target=target or {}, details=details or {})

def test_dry_run_is_inconclusive():
    assert EnforcementVerifier().verify(result("terminate_process", "dry_run")).status == "inconclusive"

def test_failed_enforcement_is_not_verified():
    assert EnforcementVerifier().verify(result("block_ip", "failed")).status == "not_verified"

def test_unknown_action_is_unsupported():
    assert EnforcementVerifier().verify(result("unknown")).status == "unsupported"


def test_block_execution_verification(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o600)

    identity = p.stat()

    r = EnforcementVerifier().verify(result(
        "block_execution",
        details={
            "path": str(p),
            "device": identity.st_dev,
            "inode": identity.st_ino
        }
    ))

    assert r.status == "verified"
    assert r.evidence["executable"] is False

def test_execution_not_verified(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o700)

    identity = p.stat()

    r = EnforcementVerifier().verify(result(
        "block_execution",
        details={
            "path": str(p),
            "device": identity.st_dev,
            "inode": identity.st_ino
        }
    ))

    assert r.status == "not_verified"
    assert r.evidence["executable"] is True
def test_recovery_requires_authorization(tmp_path):
    p = tmp_path / "sample"; p.write_text("safe"); p.chmod(0o600)
    e = result("block_execution", details={"path": str(p), "original_mode": "0o700", "new_mode": "0o600"})
    assert RecoveryManager().recover(e).status == "rejected"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600

def test_recovery_restores_original_mode(tmp_path):
    p = tmp_path / "sample"; p.write_text("safe"); p.chmod(0o600)
    file_stat = p.stat()
    e = result("block_execution", details={
        "path": str(p),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": file_stat.st_dev,
        "inode": file_stat.st_ino
    })
    assert RecoveryManager().recover(e, authorized=True).status == "recovered"
    assert stat.S_IMODE(p.stat().st_mode) == 0o700

def test_recovery_refuses_later_file_change(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o640)

    file_stat = p.stat()
    e = result("block_execution", details={
        "path": str(p),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": file_stat.st_dev,
        "inode": file_stat.st_ino
    })

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
def test_process_termination_is_not_reversible():
    assert RecoveryManager().recover(result("terminate_process"), authorized=True).status == "rejected"

def test_logger_writes_jsonl(tmp_path):
    p = tmp_path / "logs" / "task04.jsonl"
    Task04Logger(str(p)).write(VerificationResult("ENF-1", "F-1", "block_execution", "verified", "ok"))
    assert json.loads(p.read_text())["status"] == "verified"


def test_process_termination_verified(monkeypatch):
    import adis_task04.verifier as verifier_module

    def fake_kill(pid, sig):
        raise ProcessLookupError()

    monkeypatch.setattr(verifier_module.os, "kill", fake_kill)
    monkeypatch.setattr(verifier_module, "_proc_starttime", lambda pid: None)

    e = result("terminate_process", details={"pid": 4321, "start_time": 100})
    assert EnforcementVerifier().verify(e).status == "verified"



def test_process_still_running_not_verified(monkeypatch):
    import adis_task04.verifier as verifier_module

    monkeypatch.setattr(verifier_module.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(verifier_module, "_proc_starttime", lambda pid: 100)
    monkeypatch.setattr(verifier_module, "_proc_state", lambda pid: "S")

    e = result("terminate_process", details={"pid": 4321, "start_time": 100})
    assert EnforcementVerifier().verify(e).status == "not_verified"


def test_nftables_rule_verification():
    def fake_runner(argv):
        return 0, "ip daddr 1.2.3.4 drop", ""

    e = result("block_ip", details={
        "backend": "nft",
        "blocked": [{
            "ip": "1.2.3.4",
            "rules": [{
                "chain": "output",
"rule": "ip daddr 1.2.3.4 drop"            }]
        }]
    })

    verification = EnforcementVerifier(runner=fake_runner).verify(e)
    assert verification.status == "verified"


def test_iptables_rule_verification():
    def fake_runner(argv):
        assert argv == [
            "iptables", "-C", "OUTPUT", "-d", "1.2.3.4", "-j", "DROP"
        ]
        return 0, "", ""

    e = result("block_ip", details={
        "backend": "iptables",
        "blocked": [{
            "ip": "1.2.3.4",
            "rules": [{
                "chain": "OUTPUT",
                "rule": "-d 1.2.3.4"
            }]
        }]
    })

    verification = EnforcementVerifier(runner=fake_runner).verify(e)
    assert verification.status == "verified"


def test_protect_file_verification(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    identity = p.stat()

    def fake_runner(argv):
        assert argv[0:2] == ["lsattr", "-d"]
        return 0, "----i-------- /tmp/sample", ""

    e = result(
        "protect_file",
        details={
            "path": str(p),
            "device": identity.st_dev,
            "inode": identity.st_ino
        }
    )

    verification = EnforcementVerifier(runner=fake_runner).verify(e)

    assert verification.status == "verified"
    assert verification.evidence["attributes"] == "----i--------"

def test_failed_partial_network_enforcement_not_verified():
    e = result(
        "block_ip",
        outcome="failed",
        details={
            "backend": "nft",
            "blocked": [{
                "ip": "1.2.3.4",
                "rules": [{"chain": "output", "rule": "ip daddr 1.2.3.4"}]
            }]
        }
    )

    verification = EnforcementVerifier().verify(e)
    assert verification.status == "not_verified"


def test_recovery_rejects_already_applied():
    e = result(
        "block_execution",
        outcome="already_applied",
        details={
            "path": "/tmp/sample",
            "original_mode": "0o755"
        }
    )

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert "no state change" in recovery.message


def test_recovery_rejects_missing_file_identity(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o600)

    e = result(
        "block_execution",
        details={
            "path": str(p),
            "original_mode": "0o700",
            "new_mode": "0o600"
        }
    )

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
def test_recovery_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("safe")
    target.chmod(0o600)

    link = tmp_path / "link"
    link.symlink_to(target)

    file_stat = target.stat()
    e = result("block_execution", details={
        "path": str(link),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": file_stat.st_dev,
        "inode": file_stat.st_ino
    })

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
def test_recovery_rejects_replaced_file(tmp_path):
    p = tmp_path / "sample"
    p.write_text("original")
    p.chmod(0o600)

    original_stat = p.stat()

    e = result("block_execution", details={
        "path": str(p),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": original_stat.st_dev,
        "inode": original_stat.st_ino,
        "sha256": hashlib.sha256(b"original").hexdigest(),
    })

    p.unlink()
    p.write_text("replacement")
    p.chmod(0o600)

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert p.read_text() == "replacement"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600

def test_zombie_process_is_verified(monkeypatch):
    import adis_task04.verifier as verifier_module

    monkeypatch.setattr(verifier_module.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(verifier_module, "_proc_starttime", lambda pid: 100)
    monkeypatch.setattr(verifier_module, "_proc_state", lambda pid: "Z")

    e = result("terminate_process", details={"pid": 4321, "start_time": 100})
    assert EnforcementVerifier().verify(e).status == "verified"


def test_missing_process_metadata_is_inconclusive(monkeypatch):
    import adis_task04.verifier as verifier_module

    monkeypatch.setattr(verifier_module.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(verifier_module, "_proc_starttime", lambda pid: None)
    monkeypatch.setattr(verifier_module, "_proc_state", lambda pid: None)

    e = result("terminate_process", details={"pid": 4321, "start_time": 100})
    assert EnforcementVerifier().verify(e).status == "inconclusive"


def test_pid_reuse_is_inconclusive(monkeypatch):
    import adis_task04.verifier as verifier_module

    monkeypatch.setattr(verifier_module.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(verifier_module, "_proc_starttime", lambda pid: 200)
    monkeypatch.setattr(verifier_module, "_proc_state", lambda pid: "S")

    e = result("terminate_process", details={"pid": 4321, "start_time": 100})
    assert EnforcementVerifier().verify(e).status == "inconclusive"


def test_recovery_rejects_invalid_device_identity(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o600)

    file_stat = p.stat()
    e = result("block_execution", details={
        "path": str(p),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": "invalid",
        "inode": file_stat.st_ino
    })

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_recovery_rejects_invalid_inode_identity(tmp_path):
    p = tmp_path / "sample"
    p.write_text("safe")
    p.chmod(0o600)

    file_stat = p.stat()
    e = result("block_execution", details={
        "path": str(p),
        "original_mode": "0o700",
        "new_mode": "0o600",
        "device": file_stat.st_dev,
        "inode": "invalid"
    })

    recovery = RecoveryManager().recover(e, authorized=True)

    assert recovery.status == "rejected"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_recovery_rejects_invalid_permission_modes(tmp_path):
    invalid_modes = [
        0o700,
        True,
        "700",
        "0o888",
        "0o1000",
        None,
    ]

    for index, invalid_mode in enumerate(invalid_modes):
        p = tmp_path / f"invalid_mode_{index}"
        p.write_text("safe")
        p.chmod(0o600)
        file_stat = p.stat()

        details = {
            "path": str(p),
            "original_mode": "0o700",
            "new_mode": "0o600",
            "device": file_stat.st_dev,
            "inode": file_stat.st_ino,
        }
        details["original_mode"] = invalid_mode

        e = result("block_execution", details=details)
        recovery = RecoveryManager().recover(e, authorized=True)

        assert recovery.status == "rejected"
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_verifier_accepts_enforcement_dict(tmp_path):
    p = tmp_path / "dict_sample"
    p.write_text("safe")
    p.chmod(0o600)
    identity = p.stat()

    enforcement = {
        "finding_id": "F-DICT",
        "enforcement_id": "ENF-DICT",
        "action": "block_execution",
        "outcome": "executed",
        "target": {},
        "details": {
            "path": str(p),
            "device": identity.st_dev,
            "inode": identity.st_ino,
        },
    }

    assert EnforcementVerifier().verify(enforcement).status == "verified"


def test_verifier_accepts_to_dict_result(tmp_path):
    p = tmp_path / "to_dict_sample"
    p.write_text("safe")
    p.chmod(0o600)
    identity = p.stat()

    class EnforcementResult:
        def to_dict(self):
            return {
                "finding_id": "F-OBJ",
                "enforcement_id": "ENF-OBJ",
                "action": "block_execution",
                "outcome": "executed",
                "target": {},
                "details": {
                    "path": str(p),
                    "device": identity.st_dev,
                    "inode": identity.st_ino,
                },
            }

    assert EnforcementVerifier().verify(EnforcementResult().to_dict()).status == "verified"


def test_recovery_accepts_enforcement_dict(tmp_path):
    p = tmp_path / "recovery_dict"
    p.write_text("safe")
    p.chmod(0o600)
    identity = p.stat()

    enforcement = {
        "finding_id": "F-DICT",
        "enforcement_id": "ENF-DICT",
        "action": "block_execution",
        "outcome": "executed",
        "target": {},
        "details": {
            "path": str(p),
            "original_mode": "0o700",
            "new_mode": "0o600",
            "device": identity.st_dev,
            "inode": identity.st_ino,
        },
    }

    recovery = RecoveryManager().recover(enforcement, authorized=True)

    assert recovery.status == "recovered"
    assert stat.S_IMODE(p.stat().st_mode) == 0o700


def test_recovery_accepts_to_dict_result(tmp_path):
    p = tmp_path / "recovery_to_dict"
    p.write_text("safe")
    p.chmod(0o600)
    identity = p.stat()

    class EnforcementResult:
        def to_dict(self):
            return {
                "finding_id": "F-OBJ",
                "enforcement_id": "ENF-OBJ",
                "action": "block_execution",
                "outcome": "executed",
                "target": {},
                "details": {
                    "path": str(p),
                    "original_mode": "0o700",
                    "new_mode": "0o600",
                    "device": identity.st_dev,
                    "inode": identity.st_ino,
                },
            }

    recovery = RecoveryManager().recover(
        EnforcementResult().to_dict(), authorized=True
    )

    assert recovery.status == "recovered"
    assert stat.S_IMODE(p.stat().st_mode) == 0o700


def test_recovery_handles_malformed_details_safely():
    enforcement = {
        "finding_id": "F-BAD",
        "enforcement_id": "ENF-BAD",
        "action": "block_execution",
        "outcome": "executed",
        "target": {},
        "details": ["not", "a", "dictionary"],
    }

    recovery = RecoveryManager().recover(enforcement, authorized=True)
    assert recovery.status == "rejected"


def test_logger_restricts_existing_file_permissions(tmp_path):
    log_path = tmp_path / "task04.jsonl"
    log_path.write_text("")
    log_path.chmod(0o644)

    logger = Task04Logger(str(log_path))
    logger.write(VerificationResult(
        "ENF-1", "F-1", "block_execution", "verified", "ok"
    ))

    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600


def test_logger_rejects_symlink(tmp_path):
    import pytest

    target = tmp_path / "target.jsonl"
    target.write_text("original\n")

    link = tmp_path / "task04.jsonl"
    link.symlink_to(target)

    logger = Task04Logger(str(link))

    with pytest.raises(OSError):
        logger.write(VerificationResult(
            "ENF-1", "F-1", "block_execution", "verified", "ok"
        ))

    assert target.read_text() == "original\n"


def test_network_rejects_invalid_ip_address():
    e = result("block_ip", details={
        "backend": "iptables",
        "blocked": [{"ip": "999.999.999.999", "rules": [{"chain": "INPUT"}]}]
    })
    assert EnforcementVerifier().verify(e).status == "inconclusive"


def test_iptables_uses_ip6tables_for_ipv6():
    def fake_runner(argv):
        assert argv[0] == "ip6tables"
        assert "2001:db8::1" in argv
        return 0, "", ""

    e = result("block_ip", details={
        "backend": "iptables",
        "blocked": [{
            "ip": "2001:db8::1",
            "rules": [{"chain": "INPUT"}]
        }]
    })
    assert EnforcementVerifier(runner=fake_runner).verify(e).status == "verified"


def test_iptables_command_error_is_inconclusive():
    def fake_runner(argv):
        return 2, "", "Permission denied"

    e = result("block_ip", details={
        "backend": "iptables",
        "blocked": [{
            "ip": "1.2.3.4",
            "rules": [{"chain": "INPUT"}]
        }]
    })
    verification = EnforcementVerifier(runner=fake_runner).verify(e)
    assert verification.status == "inconclusive"
    assert "Permission denied" in verification.message


def test_nftables_command_error_is_inconclusive():
    def fake_runner(argv):
        return 1, "", "Operation not permitted"

    e = result("block_ip", details={
        "backend": "nft",
        "blocked": [{
            "ip": "1.2.3.4",
            "rules": [{
                "chain": "output",
                "rule": "ip daddr 1.2.3.4 drop"
            }]
        }]
    })
    verification = EnforcementVerifier(runner=fake_runner).verify(e)
    assert verification.status == "inconclusive"
    assert "Operation not permitted" in verification.message
