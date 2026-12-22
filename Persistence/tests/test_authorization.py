import json
import tempfile
from pathlib import Path

from core.authorization import AuthorizationEngine


BASE_EVENT = {
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service"
}


def create_engine(policies):
    temp_dir = tempfile.TemporaryDirectory()
    policy_path = Path(temp_dir.name) / "policy.json"

    policy_path.write_text(
        json.dumps({
            "policy_version": "1.0.0",
            "default_decision": "unknown",
            "policies": policies
        }),
        encoding="utf-8"
    )

    engine = AuthorizationEngine(policy_path)
    return engine, temp_dir


def run_test(name, actual, expected):
    passed = actual == expected
    print(name, "PASS" if passed else "FAIL")
    return passed


results = []

# 1. Explicit authorized policy
engine, temp = create_engine([{
    "policy_id": "AUTH-001",
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service",
    "decision": "authorized"
}])

results.append(run_test(
    "Explicit authorized policy",
    engine.evaluate(BASE_EVENT),
    "authorized"
))
temp.cleanup()


# 2. Explicit unauthorized policy
engine, temp = create_engine([{
    "policy_id": "AUTH-002",
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service",
    "decision": "unauthorized"
}])

results.append(run_test(
    "Explicit unauthorized policy",
    engine.evaluate(BASE_EVENT),
    "unauthorized"
))
temp.cleanup()


# 3. No matching policy
engine, temp = create_engine([])

results.append(run_test(
    "No matching policy",
    engine.evaluate(BASE_EVENT),
    "unknown"
))
temp.cleanup()


# 4. Category alias normalization
engine, temp = create_engine([{
    "policy_id": "AUTH-004",
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service",
    "decision": "authorized"
}])

alias_event = BASE_EVENT.copy()
alias_event["category"] = "systemd_service"

results.append(run_test(
    "Systemd category alias",
    engine.evaluate(alias_event),
    "authorized"
))
temp.cleanup()


# 5. Different path must not match
engine, temp = create_engine([{
    "policy_id": "AUTH-005",
    "category": "systemd",
    "event": "service_created",
    "path": "/etc/systemd/system/demo.service",
    "decision": "authorized"
}])

different_path = BASE_EVENT.copy()
different_path["path"] = "/tmp/unknown.service"

results.append(run_test(
    "Different path",
    engine.evaluate(different_path),
    "unknown"
))
temp.cleanup()


# 6. Conflicting policies must return unknown
conflicting_policies = [
    {
        "policy_id": "AUTH-006A",
        "category": "systemd",
        "event": "service_created",
        "path": "/etc/systemd/system/demo.service",
        "decision": "authorized"
    },
    {
        "policy_id": "AUTH-006B",
        "category": "systemd",
        "event": "service_created",
        "path": "/etc/systemd/system/demo.service",
        "decision": "unauthorized"
    }
]

engine, temp = create_engine(conflicting_policies)

results.append(run_test(
    "Conflicting policies",
    engine.evaluate(BASE_EVENT),
    "unknown"
))
temp.cleanup()


# 7. Invalid event input
engine, temp = create_engine([])

results.append(run_test(
    "Invalid event input",
    engine.evaluate(None),
    "unknown"
))
temp.cleanup()


print("\nAuthorization Test Summary")
print("---------------------------")
print("Total:", len(results))
print("Passed:", sum(results))
print("Failed:", len(results) - sum(results))

if not all(results):
    raise SystemExit("TEST FAILED")

print("TEST PASSED")
