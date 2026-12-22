import contextlib
import io
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock

import monitor.file_monitor as monitor_module
from monitor.file_monitor import PersistenceMonitor
from core.authorization import AuthorizationEngine


def run_test():
    cases = [
        {
            "rule_id": "PERSIST-107",
            "category": "cron",
            "event_type": "MODIFIED",
            "event": "cron_modified",
            "relative_path": "tests/watch_target/cron/crontab",
            "analyzer": "cron_analyzer",
            "record_field": "cron_analysis",
            "analysis": {
                "analyzer": "cron",
                "analysis_status": "analyzed",
                "risk_score": 2,
                "risk_level": "medium",
                "indicators": ["cron_shell_command_string"],
                "evidence": ["Synthetic Cron indicator"],
            },
        },
        {
            "rule_id": "PERSIST-108",
            "category": "shell_startup",
            "event_type": "MODIFIED",
            "event": "startup_modified",
            "relative_path": "tests/watch_target/shell/.bashrc",
            "analyzer": "shell_startup_analyzer",
            "record_field": "shell_startup_analysis",
            "analysis": {
                "analyzer": "shell_startup",
                "analysis_status": "analyzed",
                "risk_score": 3,
                "risk_level": "medium",
                "indicators": ["startup_eval_dynamic_content"],
                "evidence": ["Synthetic startup indicator"],
            },
        },
        {
            "rule_id": "PERSIST-109",
            "category": "systemd_timer",
            "event_type": "CREATED",
            "event": "timer_created",
            "relative_path": "tests/watch_target/timers/agent.timer",
            "analyzer": "systemd_timer_analyzer",
            "record_field": "timer_analysis",
            "analysis": {
                "analyzer": "systemd_timer",
                "analysis_status": "analyzed",
                "risk_score": 4,
                "risk_level": "high",
                "indicators": ["timer_file_is_world_writable"],
                "evidence": ["Synthetic world-writable timer"],
            },
        },
    ]

    original_log_file = monitor_module.LOG_FILE
    passed = 0

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        log_path = root / "events.jsonl"
        policies = []

        for case in cases:
            target = root / case["relative_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("# synthetic test file\n", encoding="utf-8")

            case["path"] = str(target.resolve())

            policies.append({
                "policy_id": "AUTH-TEST-" + case["rule_id"],
                "category": case["category"],
                "event": case["event"],
                "path": case["path"],
                "decision": "unauthorized",
            })

        policy_path = root / "policy.json"
        policy_path.write_text(
            json.dumps({
                "policy_version": "1.0.0",
                "default_decision": "unknown",
                "policies": policies,
            }),
            encoding="utf-8",
        )

        handler = PersistenceMonitor()
        handler.authorization_engine = AuthorizationEngine(policy_path)

        for case in cases:
            analyzer = Mock()
            analyzer.analyze.return_value = case["analysis"]
            setattr(handler, case["analyzer"], analyzer)

        monitor_module.LOG_FILE = log_path

        try:
            with contextlib.redirect_stdout(io.StringIO()):
                for case in cases:
                    handler.log_event(
                        case["event_type"],
                        case["path"],
                    )

            records = [
                json.loads(line)
                for line in log_path.read_text(
                    encoding="utf-8"
                ).splitlines()
            ]

            assert len(records) == 3
            print("Three monitor events recorded: PASS")

            for case, record in zip(cases, records):
                assert record["category"] == case["category"]
                assert record["matcher_event"] == case["event"]
                assert record["authorization_status"] == "unauthorized"
                assert record["authorized"] is False
                assert record[case["record_field"]] == case["analysis"]

                matched_ids = {
                    match["rule_id"] for match in record["matches"]
                }

                assert case["rule_id"] in matched_ids
                assert record["status"] == "threat_detected"

                response_actions = record["response_actions"]
                assert any(
                    action["rule_id"] == case["rule_id"]
                    and action["action"] == "queue_for_manual_review"
                    and action["status"] == "pending"
                    for action in response_actions
                )

                print(case["rule_id"], "RESPONSE ACTION PASS")

                getattr(handler, case["analyzer"]).analyze.assert_called_once_with(
                    case["path"]
                )

                print(case["rule_id"], "MONITOR INTEGRATION PASS")
                passed += 1

        finally:
            monitor_module.LOG_FILE = original_log_file

    print()
    print(f"Integration cases passed: {passed}/3")
    assert passed == 3
    print("ALL MONITOR ANALYSIS RULE TESTS PASSED")


if __name__ == "__main__":
    run_test()
