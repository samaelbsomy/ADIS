from pathlib import Path
from core.matcher import DetectionMatcher

matcher = DetectionMatcher()

test_event = {
    "event": "service_created",
    "authorized": None,
    "path": "tests/watch_target/test.service",
    "evidence": "Synthetic test event"
}

print("\nMonitor -> Matcher Integration Test")
print("-----------------------------------")

results = matcher.match_event(test_event)

print("Matches:", len(results))

assert results == [], "Unknown authorization must not trigger a threat match"

print("Unknown authorization handled safely")
print("TEST PASSED")
