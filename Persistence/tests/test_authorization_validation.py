import json
import tempfile
from pathlib import Path

from core.authorization import AuthorizationEngine


def create_engine(document):
    temp_dir = tempfile.TemporaryDirectory()
    policy_path = Path(temp_dir.name) / "policy.json"

    policy_path.write_text(
        json.dumps(document),
        encoding="utf-8"
    )

    engine = AuthorizationEngine(policy_path)
    return engine, temp_dir


def valid_policy(policy_id="AUTH-001"):
    return {
        "policy_id": policy_id,
        "category": "systemd",
        "event": "service_created",
        "path": "/etc/systemd/system/demo.service",
        "decision": "authorized"
    }


def run_test(name, condition):
    passed = bool(condition)
    print(name, "PASS" if passed else "FAIL")
    return passed


results = []

# 1. Duplicate policy IDs
first = valid_policy("AUTH-DUP")
second = valid_policy("AUTH-DUP")
second["decision"] = "unauthorized"

engine, temp = create_engine({
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [first, second]
})

results.append(run_test(
    "Duplicate policy ID rejected",
    len(engine.policies) == 0
    and any("duplicate policy_id" in e for e in engine.errors)
))
temp.cleanup()


# 2. Relative path must be rejected
policy = valid_policy()
policy["path"] = "etc/systemd/demo.service"

engine, temp = create_engine({
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [policy]
})

results.append(run_test(
    "Relative path rejected",
    len(engine.policies) == 0
    and any("path must be absolute" in e for e in engine.errors)
))
temp.cleanup()


# 3. Invalid decision must be rejected
policy = valid_policy()
policy["decision"] = "maybe"

engine, temp = create_engine({
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [policy]
})

results.append(run_test(
    "Invalid decision rejected",
    len(engine.policies) == 0
    and any("invalid decision" in e for e in engine.errors)
))
temp.cleanup()


# 4. Missing required field must be rejected
policy = valid_policy()
del policy["path"]

engine, temp = create_engine({
    "policy_version": "1.0.0",
    "default_decision": "unknown",
    "policies": [policy]
})

results.append(run_test(
    "Missing field rejected",
    len(engine.policies) == 0
    and any("missing required fields" in e for e in engine.errors)
))
temp.cleanup()


# 5. Invalid default decision must be reported
engine, temp = create_engine({
    "policy_version": "1.0.0",
    "default_decision": "authorized",
    "policies": []
})

results.append(run_test(
    "Unsafe default decision reported",
    any("default_decision" in e for e in engine.errors)
))
temp.cleanup()


print("\nAuthorization Validation Summary")
print("---------------------------------")
print("Total:", len(results))
print("Passed:", sum(results))
print("Failed:", len(results) - sum(results))

if not all(results):
    raise SystemExit("TEST FAILED")

print("TEST PASSED")
