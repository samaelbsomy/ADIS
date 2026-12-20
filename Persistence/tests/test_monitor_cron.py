import contextlib
import io
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock

import monitor.file_monitor as monitor_module
from monitor.file_monitor import PersistenceMonitor


def run_test():
    with tempfile.TemporaryDirectory() as directory:
        temp_dir = Path(directory)

        log_path = temp_dir / "events.jsonl"
        cron_path = temp_dir / "crontab"
        startup_path = temp_dir / "shell" / ".bashrc"

        cron_path.write_text(
            "# synthetic cron file\n",
            encoding="utf-8",
        )

        startup_path.parent.mkdir(parents=True)
        startup_path.write_text(
            "# synthetic startup file\n",
            encoding="utf-8",
        )

        handler = PersistenceMonitor()

        cron_result = {
            "analyzer": "cron",
            "analysis_status": "analyzed",
            "risk_score": 4,
            "risk_level": "high",
            "indicators": ["cron_uses_temporary_executable"],
        }

        handler.cron_analyzer = Mock()
        handler.cron_analyzer.analyze.return_value = cron_result

        handler.systemd_analyzer = Mock()
        handler.shell_startup_analyzer = Mock()
        handler.shell_startup_analyzer.analyze.return_value = None

        original_log_file = monitor_module.LOG_FILE
        monitor_module.LOG_FILE = log_path

        try:
            for event_type in ("CREATED", "MODIFIED", "MOVED"):
                with contextlib.redirect_stdout(io.StringIO()):
                    handler.log_event(event_type, str(cron_path))

            records = [
                json.loads(line)
                for line in log_path.read_text(
                    encoding="utf-8"
                ).splitlines()
            ]

            assert len(records) == 3
            print("Three Cron events recorded: PASS")

            assert all(record["category"] == "cron" for record in records)
            print("Cron category classified: PASS")

            assert all(
                record["cron_analysis"] == cron_result
                for record in records
            )
            print("Cron analysis recorded in JSONL: PASS")

            assert handler.cron_analyzer.analyze.call_count == 3
            print("Cron analyzer invoked for all three events: PASS")

            handler.systemd_analyzer.analyze.assert_not_called()
            print("Systemd analyzer not used for Cron: PASS")

            with contextlib.redirect_stdout(io.StringIO()):
                handler.log_event(
                    "MODIFIED",
                    str(startup_path),
                )

            records = [
                json.loads(line)
                for line in log_path.read_text(
                    encoding="utf-8"
                ).splitlines()
            ]

            assert len(records) == 4
            assert records[3]["category"] == "shell_startup"
            assert records[3]["cron_analysis"] is None
            print("Cron analyzer not used for Shell Startup: PASS")

            assert handler.cron_analyzer.analyze.call_count == 3
            print("Cron analyzer call count unchanged: PASS")

        finally:
            monitor_module.LOG_FILE = original_log_file


if __name__ == "__main__":
    run_test()
    print("ALL MONITOR CRON TESTS PASSED")
