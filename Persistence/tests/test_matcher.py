import json
from core.matcher import DetectionMatcher

matcher = DetectionMatcher()

with open("tests/persistence_scenarios.jsonl", encoding="utf-8") as f:
    scenarios = [json.loads(line) for line in f if line.strip()]

correct = 0

for scenario in scenarios:
    event = {
        "event": scenario["event"],
        "authorized": scenario["authorized"],
        "category": scenario["category"],
        "path": scenario["path"]
    }

    matches = matcher.match_event(event)

    detected = len(matches) > 0
    expected = scenario["label"] == "attack"

    passed = detected == expected

    if passed:
        correct += 1

    print(
        scenario.get("scenario_id", "UNKNOWN"),
        scenario["category"],
        scenario["label"],
        "PASS" if passed else "FAIL"
    )

print("\nTest Summary")
print("Total:", len(scenarios))
print("Passed:", correct)
print("Failed:", len(scenarios) - correct)
