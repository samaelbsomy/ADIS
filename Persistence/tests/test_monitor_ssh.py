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
        ssh_path = temp_dir / ".ssh" / "authorized_keys"
        cron_path = temp_dir / "crontab"

        ssh_path.parent.mkdir(parents=True)
        ssh_path.write_text("# synthetic SSH file\n", encoding="utf-8")
        cron_path.write_text("# synthetic cron file\n", encoding="utf-8")

        handler = PersistenceMonitor()

        ssh_result = {
            "analyzer": "ssh_keys",
            "analysis_status": "analyzed",
            "entries_analyzed": 1,
            "risk_score": 0,
            "risk_level": "low",
            "indicators": [],
        }

        handler.ssh_key_analyzer = Mock()
        handler.ssh_key_analyzer.analyze.return_value = ssh_result
        handler.systemd_analyzer = Mock()
        handler.shell_startup_analyzer = Mock()
        handler.cron_analyzer = Mock()
        handler.cron_analyzer.analyze.return_value = None

        original_log_file = monitor_module.LOG_FILE
        monitor_module.LOG_FILE = log_path

        try:
            with contextlib.redirect_stdout(io.StringIO()):
                handler.log_event("CREATED", str(ssh_path))

            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
            ]

            assert len(records) == 1
            record = records[0]

            assert record["category"] == "ssh_keys"
            print("SSH category classified: PASS")

            assert record["ssh_analysis"] == ssh_result
            print("SSH analysis recorded in JSONL: PASS")

            handler.ssh_key_analyzer.analyze.assert_called_once()
            print("SSH analyzer invoked: PASS")

            assert record["systemd_analysis"] is None
            assert record["cron_analysis"] is None
            assert record["shell_startup_analysis"] is None
            print("Other analyzers not used for SSH event: PASS")

            with contextlib.redirect_stdout(io.StringIO()):
                handler.log_event("MODIFIED", str(cron_path))

            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
            ]

            assert len(records) == 2
            assert records[1]["category"] == "cron"
            assert records[1]["ssh_analysis"] is None
            print("Non-SSH event does not run SSH analyzer: PASS")

            handler.ssh_key_analyzer.analyze.assert_called_once()
            print("SSH analyzer call count unchanged: PASS")

        finally:
            monitor_module.LOG_FILE = original_log_file


if __name__ == "__main__":
    run_test()
    print("ALL MONITOR SSH TESTS PASSED")
