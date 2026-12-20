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
        startup_path = (
            temp_dir / "shell" / ".bashrc"
        )
        cron_path = temp_dir / "crontab"

        startup_path.parent.mkdir(parents=True)

        startup_path.write_text(
            "# synthetic startup file\n",
            encoding="utf-8",
        )
        cron_path.write_text(
            "# synthetic cron file\n",
            encoding="utf-8",
        )

        handler = PersistenceMonitor()

        startup_result = {
            "analyzer": "shell_startup",
            "analysis_status": "success",
            "risk_score": 4,
            "risk_level": "high",
            "indicators": ["startup_download_piped_to_shell"],
        }

        handler.shell_startup_analyzer = Mock()
        handler.shell_startup_analyzer.analyze.return_value = (
            startup_result
        )

        handler.systemd_analyzer = Mock()

        original_log_file = monitor_module.LOG_FILE
        monitor_module.LOG_FILE = log_path

        try:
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

            assert len(records) == 1
            record = records[0]

            assert record["category"] == "shell_startup"
            print("Startup category classified: PASS")

            assert record["shell_startup_analysis"] == startup_result
            print("Startup analysis recorded in JSONL: PASS")

            handler.shell_startup_analyzer.analyze.assert_called_once()
            print("Startup analyzer invoked: PASS")

            assert record["systemd_analysis"] is None
            print("Systemd analyzer not used for startup: PASS")

            with contextlib.redirect_stdout(io.StringIO()):
                handler.log_event(
                    "MODIFIED",
                    str(cron_path),
                )

            records = [
                json.loads(line)
                for line in log_path.read_text(
                    encoding="utf-8"
                ).splitlines()
            ]

            assert len(records) == 2
            assert records[1]["category"] == "cron"
            assert records[1]["shell_startup_analysis"] is None
            print("Cron event does not run startup analyzer: PASS")

            handler.shell_startup_analyzer.analyze.assert_called_once()
            print("Startup analyzer call count unchanged: PASS")

        finally:
            monitor_module.LOG_FILE = original_log_file


if __name__ == "__main__":
    run_test()
    print("ALL MONITOR SHELL STARTUP TESTS PASSED")
