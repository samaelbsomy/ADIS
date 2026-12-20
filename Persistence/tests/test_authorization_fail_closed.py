import json
import tempfile
from pathlib import Path

from core.authorization import AuthorizationEngine


valid = {
    "policy_id": "AUTH-001",
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service",
    "decision": "authorized"
}

invalid = {
    "policy_id": "AUTH-002",
    "category": "systemd",
    "event": "service_created",
    "path": "relative/path",
    "decision": "authorized"
}

document = {
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [valid, invalid]
}

event = {
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service"
}

with tempfile.TemporaryDirectory() as directory:
    policy_path = Path(directory) / "policy.json"
    policy_path.write_text(json.dumps(document), encoding="utf-8")

    engine = AuthorizationEngine(policy_path)

    assert len(engine.errors) > 0
    assert len(engine.policies) == 0
    assert engine.evaluate(event) == "unknown"

    print("Invalid policy detected: PASS")
    print("All policies rejected: PASS")
    print("Authorization remains unknown: PASS")

print("TEST PASSED")
