import os, subprocess, pytest
from adis_enforcement import EnforcementEngine, EnforcementLog, Policy
from adis_enforcement.adapters import FilesystemAdapter, NetworkAdapter, ProcessAdapter

POLICY = {
    "version": 7, "default_min_confidence": 0.9, "terminate_grace_seconds": 1,
    "rules": [
        {"category": "malicious_process", "action": "terminate_process", "min_confidence": 0.9},
        {"category": "unauthorized_execution", "action": "block_execution", "min_confidence": 0.9},
        {"category": "malicious_ip", "action": "block_ip", "min_confidence": 0.8},
        {"category": "malicious_domain", "action": "block_domain", "min_confidence": 0.8},
        {"category": "protected_resource_modification", "action": "protect_file", "min_confidence": 0.9},
    ],
    "protected": {"process_names": ["systemd", "sshd"], "ips": ["10.0.0.0/8"], "paths": ["/usr/bin/sudo"]},
    "allowlist": {"ips": ["198.51.100.7"], "domains": ["trusted.example"], "process_paths": [], "paths": []},
}


@pytest.fixture(autouse=True)
def never_touch_real_system_files(monkeypatch, tmp_path):
    """Safety net: tests may only chmod files under pytest's tmp dir."""
    real = os.chmod
    def guarded(path, mode, *a, **k):
        assert os.path.realpath(path).startswith(os.path.realpath(str(tmp_path.parent))), f"test tried to chmod {path}"
        return real(path, mode, *a, **k)
    monkeypatch.setattr(os, "chmod", guarded)


class FakeSystem:
    """Records commands instead of touching the real firewall / filesystem flags."""
    def __init__(self):
        self.cmds, self.rules, self.immutable, self.fail = [], set(), set(), False

    def __call__(self, argv):
        argv = list(argv); self.cmds.append(argv)
        if self.fail and argv[0] in ("nft", "chattr", "iptables") and argv[1:3] != ["add", "table"]:
            return 1, "", "Operation not permitted"
        if argv[:3] == ["nft", "list", "chain"]:
            chain = argv[5]   # nft list chain inet adis <chain>
            return 0, "\n".join(f"{r[1]} drop" for r in self.rules if r[0] == chain), ""
        if argv[:3] == ["nft", "add", "rule"]:
            chain = argv[5]; self.rules.add((chain, " ".join(argv[6:-1]))); return 0, "", ""
        if argv[0] == "lsattr":
            return 0, ("----i--------" if argv[-1] in self.immutable else "-------------") + " " + argv[-1], ""
        if argv[0] == "chattr":
            self.immutable.add(argv[-1]); return 0, "", ""
        return 0, "", ""


@pytest.fixture
def policy(): return Policy.from_dict(POLICY)

@pytest.fixture
def fake(): return FakeSystem()

@pytest.fixture
def logfile(tmp_path): return str(tmp_path / "enf.jsonl")

@pytest.fixture
def engine(policy, fake, logfile):
    resolver = lambda d: {"evil.example": ["203.0.113.9"], "mixed.example": ["203.0.113.9", "10.1.1.1"]}[d]
    return EnforcementEngine(policy, EnforcementLog(logfile),
                             [ProcessAdapter(), NetworkAdapter(fake, resolver), FilesystemAdapter(fake)])

@pytest.fixture
def victim():
    p = subprocess.Popen(["sleep", "300"])
    yield p
    if p.poll() is None: p.kill()
    p.wait()

def finding(cat, target, status="confirmed", conf=0.97, fid="F-1", module="test"):
    return {"finding_id": fid, "module": module, "category": cat, "status": status,
            "confidence": conf, "target": target, "evidence": ["unit test"]}
