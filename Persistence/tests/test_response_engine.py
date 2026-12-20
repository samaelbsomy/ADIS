from response.response_engine import ResponseEngine


engine = ResponseEngine()
passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS: {name}")
    else:
        failed += 1
        print(f"FAIL: {name}")


# 1. Supported manual review
matches = [{
    "rule_id": "PERSIST-101",
    "name": "Suspicious persistence",
    "severity": "high",
    "response": "manual_review",
}]

actions = engine.process(
    matches,
    {"event": "service_created", "path": "/tmp/test.service"}
)

check(
    "Manual review action generated",
    len(actions) == 1
    and actions[0]["action"] == "queue_for_manual_review"
    and actions[0]["status"] == "pending"
)

# 2. Empty matches
check("Empty matches produce no actions", engine.process([]) == [])

# 3. Unsupported response
actions = engine.process([{
    "rule_id": "TEST-001",
    "response": "automatic_delete",
}])

check(
    "Unsupported response handled safely",
    len(actions) == 1
    and actions[0]["status"] == "unsupported_response"
)

# 4. Invalid matches input
try:
    engine.process("invalid")
    invalid_input_rejected = False
except TypeError:
    invalid_input_rejected = True

check("Invalid input rejected", invalid_input_rejected)

print("\n===== RESPONSE ENGINE TESTS =====")
print(f"Passed: {passed}")
print(f"Failed: {failed}")

if failed == 0:
    print("ALL RESPONSE ENGINE TESTS PASSED")
