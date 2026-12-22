import json
import tempfile
import contextlib
import io

from pathlib import Path

import monitor.file_monitor as monitor_module
from monitor.file_monitor import PersistenceMonitor
from core.authorization import AuthorizationEngine


event_path = (
    Path("tests/watch_target/systemd/unauthorized_test.service")
    .resolve()
)

policy = {
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [
        {
            "policy_id": "AUTH-TEST-001",
            "category": "systemd",
            "event": "service_created",
            "path": str(event_path),
            "decision": "unauthorized"
        }
    ]
}

with tempfile.TemporaryDirectory() as directory:
    temp_dir = Path(directory)

    policy_path = temp_dir / "policy.json"
    log_path = temp_dir / "events.jsonl"

    policy_path.write_text(
        json.dumps(policy),
        encoding="utf-8"
    )

    handler = PersistenceMonitor()
    handler.authorization_engine = AuthorizationEngine(policy_path)

    monitor_module.LOG_FILE = log_path

    with contextlib.redirect_stdout(io.StringIO()):
        handler.log_event("CREATED", str(event_path))

    records = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert len(records) == 1

    record = records[0]

    assert record["authorization_status"] == "unauthorized"
    print("Unauthorized policy detected: PASS")

    assert record["authorized"] is False
    print("Authorization converted to False: PASS")

    assert any(
        match["rule_id"] == "PERSIST-101"
        for match in record["matches"]
    )
    print("PERSIST-101 matched: PASS")

    assert record["status"] == "threat_detected"
    print("Threat status assigned: PASS")

print("TEST PASSED")
