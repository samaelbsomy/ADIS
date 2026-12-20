import json
import tempfile

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from core.authorization import AuthorizationEngine
from monitor.file_monitor import PersistenceMonitor


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    assert condition, name


with open("tests/persistence_scenarios.jsonl", encoding="utf-8") as file:
    scenarios = [
        json.loads(line)
        for line in file
        if line.strip()
    ]

scenarios = [
    scenario
    for scenario in scenarios
    if scenario.get("scenario_id") in {"SC-009", "SC-010"}
]

check("Both Timer scenarios loaded", len(scenarios) == 2)

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)

    timer_dir = root / "tests" / "watch_target" / "timers"
    timer_dir.mkdir(parents=True)

    scenario_paths = {}

    for scenario in scenarios:
        filename = (
            "unknown.timer"
            if scenario["scenario_id"] == "SC-009"
            else "logrotate.timer"
        )

        timer_path = timer_dir / filename

        if scenario["scenario_id"] == "SC-009":
            content = "[Timer]\nOnActiveSec=5s\n"
        else:
            content = "[Timer]\nOnCalendar=daily\n"

        timer_path.write_text(content, encoding="utf-8")
        scenario_paths[scenario["scenario_id"]] = timer_path

    policies = []

    for scenario in scenarios:
        policies.append({
            "policy_id": "TEST-" + scenario["scenario_id"],
            "category": scenario["category"],
            "event": scenario["event"],
            "path": str(scenario_paths[scenario["scenario_id"]]),
            "decision": (
                "authorized"
                if scenario["authorized"]
                else "unauthorized"
            ),
        })

    policy_path = root / "authorization_policy.json"
    policy_path.write_text(
        json.dumps({
            "policy_version": "test",
            "default_decision": "unknown",
            "policies": policies,
        }),
        encoding="utf-8",
    )

    handler = PersistenceMonitor()
    handler.authorization_engine = AuthorizationEngine(policy_path)

    check(
        "Temporary authorization policies loaded",
        len(handler.authorization_engine.policies) == 2
        and not handler.authorization_engine.errors,
    )

    log_path = root / "persistence_events.jsonl"

    with patch("monitor.file_monitor.LOG_FILE", log_path):
        with redirect_stdout(StringIO()):
            for scenario in scenarios:
                handler.log_event(
                    "CREATED",
                    scenario_paths[scenario["scenario_id"]],
                )

    records = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    check("Two end-to-end events recorded", len(records) == 2)

    records_by_path = {
        record["path"]: record
        for record in records
    }

    attack = records_by_path[
        str(scenario_paths["SC-009"])
    ]

    benign = records_by_path[
        str(scenario_paths["SC-010"])
    ]

    check(
        "SC-009 classified as systemd_timer",
        attack["category"] == "systemd_timer",
    )

    check(
        "SC-010 classified as systemd_timer",
        benign["category"] == "systemd_timer",
    )

    check(
        "SC-009 authorization is unauthorized",
        attack["authorization_status"] == "unauthorized"
        and attack["authorized"] is False,
    )

    check(
        "SC-010 authorization is authorized",
        benign["authorization_status"] == "authorized"
        and benign["authorized"] is True,
    )

    check(
        "SC-009 matches PERSIST-105",
        any(
            match["rule_id"] == "PERSIST-105"
            for match in attack["matches"]
        ),
    )

    check(
        "SC-009 threat detected",
        attack["status"] == "threat_detected",
    )

    check(
        "SC-010 has no unauthorized threat match",
        benign["matches"] == []
        and benign["status"] == "authorized",
    )

    check(
        "SC-009 timer analyzer executed",
        attack["timer_analysis"]["analysis_status"] == "analyzed",
    )

    check(
        "SC-010 timer analyzer executed",
        benign["timer_analysis"]["analysis_status"] == "analyzed",
    )

    check(
        "SC-009 short interval detected",
        "very_short_timer_interval"
        in attack["timer_analysis"]["indicators"],
    )

    check(
        "SC-010 normal schedule has no short interval indicator",
        "very_short_timer_interval"
        not in benign["timer_analysis"]["indicators"],
    )

    check(
        "JSONL records contain both scenarios",
        len(records) == 2
        and all(record["matcher_event"] == "timer_created"
                for record in records),
    )

print("ALL SYSTEMD TIMER END-TO-END TESTS PASSED")
