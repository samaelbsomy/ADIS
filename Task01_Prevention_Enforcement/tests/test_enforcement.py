import os, stat, subprocess, time
import pytest
from conftest import finding
from adis_enforcement import Policy, PolicyError, EnforcementEngine, EnforcementLog
from adis_enforcement.adapters.process import is_alive, read_proc_starttime


# ---------------- successful blocking ----------------
def test_terminates_confirmed_malicious_process(engine, victim):
    r = engine.handle(finding("malicious_process", {"pid": victim.pid}))
    assert r.outcome == "executed", r.message
    victim.wait(timeout=5)
    assert not is_alive(victim.pid)

def test_sigkill_used_when_sigterm_ignored(engine):
    p = subprocess.Popen(["sh", "-c", "trap '' TERM; while :; do sleep 1; done"])
    time.sleep(0.3)
    try:
        r = engine.handle(finding("malicious_process", {"pid": p.pid}))
        assert r.outcome == "executed" and r.details["signal"] == "SIGKILL"
    finally:
        p.kill(); p.wait()

def test_already_dead_process_is_noop(engine):
    p = subprocess.Popen(["true"]); p.wait()
    assert engine.handle(finding("malicious_process", {"pid": p.pid})).outcome == "already_applied"

def test_block_ip_adds_rules_in_both_directions(engine, fake):
    r = engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"}))
    assert r.outcome == "executed"
    assert ("output", "ip daddr 203.0.113.50") in fake.rules
    assert ("input", "ip saddr 203.0.113.50") in fake.rules

def test_block_ip_is_idempotent(engine, fake):
    engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"}))
    assert engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"}, fid="F-2")).outcome == "already_applied"

def test_block_ipv6(engine, fake):
    r = engine.handle(finding("malicious_ip", {"ip": "2001:db8::bad"}))
    assert r.outcome == "executed" and ("output", "ip6 daddr 2001:db8::bad") in fake.rules

def test_block_domain_blocks_resolved_ips(engine, fake):
    r = engine.handle(finding("malicious_domain", {"domain": "evil.example"}))
    assert r.outcome == "executed" and ("output", "ip daddr 203.0.113.9") in fake.rules

def test_block_execution_removes_exec_bit(engine, tmp_path):
    f = tmp_path / "dropper"; f.write_text("#!/bin/sh\n"); f.chmod(0o755)
    r = engine.handle(finding("unauthorized_execution", {"path": str(f)}))
    assert r.outcome == "executed"
    assert not stat.S_IMODE(f.stat().st_mode) & 0o111
    assert r.details["original_mode"] == "0o755"        # kept for Task 04 recovery
    assert len(r.details["sha256"]) == 64

def test_protect_file_sets_immutable(engine, fake, tmp_path):
    f = tmp_path / "cfg"; f.write_text("x")
    assert engine.handle(finding("protected_resource_modification", {"path": str(f)})).outcome == "executed"
    assert any(c[:2] == ["chattr", "+i"] for c in fake.cmds)


# ---------------- rejected actions ----------------
@pytest.mark.parametrize("pid", [1, 0, -5, "abc", None, True])
def test_rejects_invalid_or_init_pid(engine, pid):
    assert engine.handle(finding("malicious_process", {"pid": pid})).outcome == "rejected"

def test_rejects_killing_self(engine):
    assert engine.handle(finding("malicious_process", {"pid": os.getpid()})).outcome == "rejected"

def test_rejects_pid_reuse_exe_mismatch(engine, victim):
    r = engine.handle(finding("malicious_process", {"pid": victim.pid, "exe": "/usr/bin/cat"}))
    assert r.outcome == "rejected" and "mismatch" in r.message and is_alive(victim.pid)

def test_rejects_pid_reuse_start_time_mismatch(engine, victim):
    r = engine.handle(finding("malicious_process", {"pid": victim.pid, "start_time": 1}))
    assert r.outcome == "rejected" and is_alive(victim.pid)

def test_accepts_matching_start_time(engine, victim):
    st = read_proc_starttime(victim.pid)
    assert engine.handle(finding("malicious_process", {"pid": victim.pid, "start_time": st})).outcome == "executed"

def test_rejects_low_confidence(engine, victim):
    r = engine.handle(finding("malicious_process", {"pid": victim.pid}, conf=0.5))
    assert r.outcome == "rejected" and "confidence" in r.message and is_alive(victim.pid)

@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "10.1.2.3",
                                "198.51.100.7", "not-an-ip", "", None, "1.2.3.4; rm -rf /"])
def test_rejects_unsafe_ips(engine, fake, ip):
    assert engine.handle(finding("malicious_ip", {"ip": ip})).outcome == "rejected"
    assert not fake.rules

@pytest.mark.parametrize("d", ["trusted.example", "sub.trusted.example", "nodot", "bad domain.com", "a.com;ls", ""])
def test_rejects_unsafe_domains(engine, fake, d):
    assert engine.handle(finding("malicious_domain", {"domain": d})).outcome == "rejected"

def test_domain_resolving_to_protected_ip_blocks_nothing(engine, fake):
    r = engine.handle(finding("malicious_domain", {"domain": "mixed.example"}))
    assert r.outcome == "rejected" and not fake.rules

@pytest.mark.parametrize("path", ["/bin/sh", "/bin/dash", "/usr/bin/bash", "/etc/shadow", "/proc/1/mem", "/",
                                  "relative/path", "/usr/bin/sudo", "/does/not/exist"])
def test_rejects_protected_or_bad_paths(engine, path):
    assert engine.handle(finding("unauthorized_execution", {"path": path})).outcome == "rejected"
    assert engine.handle(finding("protected_resource_modification", {"path": path})).outcome == "rejected"

def test_symlink_to_protected_path_rejected(engine, tmp_path):
    link = tmp_path / "lnk"; link.symlink_to("/bin/sh")
    assert engine.handle(finding("unauthorized_execution", {"path": str(link)})).outcome == "rejected"

def test_failed_execution_is_reported_not_raised(engine, fake):
    fake.fail = True
    r = engine.handle(finding("malicious_ip", {"ip": "203.0.113.77"}))
    assert r.outcome == "failed" and "nft" in r.message

def test_invalid_finding_rejected_and_logged(engine, logfile):
    assert engine.handle({"finding_id": "BAD", "category": "nope"}).outcome == "rejected"
    assert EnforcementLog(logfile).read_all()[0]["finding_id"] == "BAD"

def test_unknown_category_and_bad_confidence(engine):
    assert engine.handle(finding("made_up", {})).outcome == "rejected"
    assert engine.handle(finding("malicious_ip", {"ip": "1.1.1.1"}, conf=7)).outcome == "rejected"


# ---------------- legitimate activity ----------------
def test_suspicious_finding_is_never_enforced(engine, victim, fake):
    r = engine.handle(finding("malicious_process", {"pid": victim.pid}, status="suspicious", conf=0.99))
    assert r.outcome == "skipped_suspicious" and is_alive(victim.pid)
    r = engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"}, status="suspicious"))
    assert r.outcome == "skipped_suspicious" and not fake.rules

def test_allowlisted_process_survives(policy, logfile, victim):
    policy.allowlist["process_paths"] = [os.path.realpath(f"/proc/{victim.pid}/exe")]
    eng = EnforcementEngine(policy, EnforcementLog(logfile))
    assert eng.handle(finding("malicious_process", {"pid": victim.pid})).outcome == "rejected"
    assert is_alive(victim.pid)

def test_protected_process_name_survives(policy, logfile, victim):
    policy.protected["process_names"].append("sleep")
    eng = EnforcementEngine(policy, EnforcementLog(logfile))
    assert eng.handle(finding("malicious_process", {"pid": victim.pid})).outcome == "rejected"
    assert is_alive(victim.pid)

def test_dry_run_changes_nothing(policy, logfile, victim):
    policy.dry_run = True
    eng = EnforcementEngine(policy, EnforcementLog(logfile))
    r = eng.handle(finding("malicious_process", {"pid": victim.pid}))
    assert r.outcome == "dry_run", r.message
    assert is_alive(victim.pid)


# ---------------- logging ----------------
def test_log_records_required_fields(engine, logfile):
    engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"}, fid="F-LOG"))
    engine.handle(finding("malicious_ip", {"ip": "127.0.0.1"}, fid="F-LOG2"))
    recs = EnforcementLog(logfile).read_all()
    assert [r["finding_id"] for r in recs] == ["F-LOG", "F-LOG2"]
    for r in recs:
        assert {"finding_id", "action", "timestamp", "result"} <= set(r)
    assert recs[0]["result"] == "executed" and recs[1]["result"] == "rejected"
    assert recs[0]["policy_version"] == 7

def test_every_decision_logged_once(engine, logfile, victim):
    engine.handle_many([finding("malicious_process", {"pid": victim.pid}, status="suspicious", fid="A"),
                        finding("malicious_ip", {"ip": "203.0.113.5"}, fid="B")])
    assert len(EnforcementLog(logfile).read_all()) == 2


# ---------------- policy ----------------
def test_policy_rejects_wrong_action_for_category():
    with pytest.raises(PolicyError):
        Policy.from_dict({"rules": [{"category": "malicious_ip", "action": "terminate_process"}]})

def test_policy_rejects_duplicates_unknowns_and_bad_values():
    for bad in ({"rules": [{"category": "x", "action": "none"}]},
                {"rules": [{"category": "malicious_ip", "action": "block_ip"}] * 2},
                {"bogus": 1}, {"default_min_confidence": 3}):
        with pytest.raises(PolicyError):
            Policy.from_dict(bad)

def test_default_policy_file_loads():
    p = Policy.load(os.path.join(os.path.dirname(__file__), "..", "policies", "default_policy.json"))
    assert len(p.rules) == 5

def test_category_without_rule_is_not_enforced(logfile):
    eng = EnforcementEngine(Policy.from_dict({"rules": []}), EnforcementLog(logfile))
    assert eng.handle(finding("malicious_ip", {"ip": "203.0.113.5"})).outcome == "rejected"


# ---------------- dry-run uses the same safety checks ----------------
@pytest.mark.parametrize("cat,target", [
    ("malicious_ip", {"ip": "10.1.2.3"}),
    ("malicious_domain", {"domain": "mixed.example"}),
    ("malicious_process", {"pid": 1}),
    ("unauthorized_execution", {"path": "/bin/sh"}),
    ("protected_resource_modification", {"path": "/etc/shadow"}),
])
def test_dry_run_rejects_what_a_real_run_rejects(engine, fake, cat, target):
    engine.policy.dry_run = True
    assert engine.handle(finding(cat, target)).outcome == "rejected"
    assert not fake.cmds

def test_dry_run_allowed_network_target_changes_nothing(engine, fake):
    engine.policy.dry_run = True
    assert engine.handle(finding("malicious_ip", {"ip": "203.0.113.50"})).outcome == "dry_run"
    assert not fake.cmds

def test_ipv4_mapped_ipv6_cannot_bypass_protection(engine, fake):
    assert engine.handle(finding("malicious_ip", {"ip": "::ffff:10.1.2.3"})).outcome == "rejected"
    assert not fake.rules
