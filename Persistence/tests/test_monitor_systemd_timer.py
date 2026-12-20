import json
import tempfile

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from monitor.file_monitor import PersistenceMonitor


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    assert condition, name


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    timer_dir = root / "tests" / "watch_target" / "timers"
    timer_dir.mkdir(parents=True)

    timer_path = timer_dir / "example.timer"
    timer_path.write_text(
        "[Timer]\nOnCalendar=daily\n",
        encoding="utf-8",
    )

    handler = PersistenceMonitor()

    handler.authorization_engine.evaluate = Mock(
        return_value="authorized"
    )
    handler.matcher.match_event = Mock(return_value=[])

    handler.systemd_timer_analyzer = Mock()
    handler.systemd_timer_analyzer.analyze.return_value = {
        "analyzer": "systemd_timer",
        "analysis_status": "analyzed",
        "risk_score": 0,
        "risk_level": "low",
        "indicators": [],
        "evidence": [],
    }

    handler.systemd_analyzer = Mock()
    handler.cron_analyzer = Mock()
    handler.shell_startup_analyzer = Mock()
    handler.ssh_key_analyzer = Mock()

    log_path = root / "persistence_events.jsonl"

    with patch("monitor.file_monitor.LOG_FILE", log_path):
        with redirect_stdout(StringIO()):
            handler.log_event("CREATED", timer_path)
            handler.log_event("MODIFIED", timer_path)
            handler.log_event("MOVED", timer_path)

    records = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    check(
        "Timer category classified",
        all(record["category"] == "systemd_timer" for record in records),
    )

    check(
        "Three Timer events recorded",
        len(records) == 3,
    )

    check(
        "Timer analyzer invoked for all three events",
        handler.systemd_timer_analyzer.analyze.call_count == 3,
    )

    check(
        "Timer analysis recorded in JSONL",
        all(
            record["timer_analysis"]["analysis_status"] == "analyzed"
            for record in records
        ),
    )

    check(
        "Created Timer event mapped correctly",
        records[0]["matcher_event"] == "timer_created",
    )

    check(
        "Other analyzers not invoked",
        all(
            analyzer.analyze.call_count == 0
            for analyzer in (
                handler.systemd_analyzer,
                handler.cron_analyzer,
                handler.shell_startup_analyzer,
                handler.ssh_key_analyzer,
            )
        ),
    )

print("ALL MONITOR SYSTEMD TIMER TESTS PASSED")
