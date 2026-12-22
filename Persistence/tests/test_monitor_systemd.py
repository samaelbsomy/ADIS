import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

from monitor.file_monitor import PersistenceMonitor


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    if not condition:
        raise AssertionError(name)


def main():
    with tempfile.TemporaryDirectory() as temp_dir:
        log_path = Path(temp_dir) / "events.jsonl"

        with patch("monitor.file_monitor.LOG_FILE", log_path):
            monitor = PersistenceMonitor()

            monitor.authorization_engine = Mock()
            monitor.authorization_engine.evaluate.return_value = "unknown"

            monitor.matcher = Mock()
            monitor.matcher.match_event.return_value = []

            monitor.systemd_analyzer = Mock()
            monitor.systemd_analyzer.analyze.return_value = {
                "analyzer": "systemd",
                "analysis_status": "analyzed",
                "risk_level": "low",
            }

            monitor.cron_analyzer = Mock()
            monitor.shell_startup_analyzer = Mock()
            monitor.ssh_key_analyzer = Mock()
            monitor.systemd_timer_analyzer = Mock()

            test_path = "/tests/watch_target/systemd/example.service"

            for event_type in ("CREATED", "MODIFIED", "MOVED"):
                monitor.log_event(event_type, test_path)

            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

            check("Three Systemd events recorded", len(records) == 3)

            check(
                "Systemd category classified",
                all(record["category"] == "systemd_service" for record in records),
            )

            check(
                "Systemd analysis recorded in JSONL",
                all(
                    record["systemd_analysis"]["analyzer"] == "systemd"
                    for record in records
                ),
            )

            check(
                "Systemd analyzer invoked for all three events",
                monitor.systemd_analyzer.analyze.call_count == 3,
            )

            check(
                "Other analyzers not invoked",
                (
                    monitor.cron_analyzer.analyze.call_count == 0
                    and monitor.shell_startup_analyzer.analyze.call_count == 0
                    and monitor.ssh_key_analyzer.analyze.call_count == 0
                    and monitor.systemd_timer_analyzer.analyze.call_count == 0
                ),
            )

            check(
                "Systemd event mapping correct",
                records[0]["matcher_event"] == "service_created",
            )

    print("ALL MONITOR SYSTEMD TESTS PASSED")


if __name__ == "__main__":
    main()
