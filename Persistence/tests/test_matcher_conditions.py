import copy
from core.matcher import DetectionMatcher

matcher = DetectionMatcher()

# Use the existing systemd rule
systemd_rule = next(
    rule for rule in matcher.rules
    if rule["rule_id"] == "PERSIST-101"
)

original_rules = matcher.rules

base_event = {
    "event": "service_created",
    "authorized": False,
    "category": "systemd",
    "path": "/tmp/unknown.service"
}

tests = []

# Correct event should match
tests.append((
    "Correct event and category",
    base_event.copy(),
    True
))

# Wrong category must not match
event = base_event.copy()
event["category"] = "cron"
tests.append(("Wrong category", event, False))

# Wrong event must not match
event = base_event.copy()
event["event"] = "cron_modified"
tests.append(("Wrong event", event, False))

# Unknown authorization must not match
event = base_event.copy()
event["authorized"] = None
tests.append(("Unknown authorization", event, False))

# Test path_contains
path_rule = copy.deepcopy(systemd_rule)
path_rule["conditions"]["path_contains"] = "/etc/systemd"

matcher.rules = [path_rule]

tests.append((
    "Path does not contain required value",
    base_event.copy(),
    False
))

event = base_event.copy()
event["path"] = "/etc/systemd/system/demo.service"
tests.append((
    "Path contains required value",
    event,
    True
))

correct = 0

print("\nMatcher Condition Tests")
print("-----------------------")

for name, event, expected in tests:
    if name.startswith("Path "):
        matcher.rules = [path_rule]
    else:
        matcher.rules = [systemd_rule]

    matches = matcher.match_event(event)
    actual = len(matches) > 0
    passed = actual == expected

    if passed:
        correct += 1

    print(name, "PASS" if passed else "FAIL")

matcher.rules = original_rules

print("\nTotal:", len(tests))
print("Passed:", correct)
print("Failed:", len(tests) - correct)

if correct != len(tests):
    raise SystemExit("TEST FAILED")

print("TEST PASSED")
