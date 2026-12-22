import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from core.matcher import DetectionMatcher
from core.path_classifier import classify_path
from core.authorization import AuthorizationEngine
from core.systemd_analyzer import SystemdAnalyzer
from core.shell_startup_analyzer import ShellStartupAnalyzer
from core.cron_analyzer import CronAnalyzer
from core.ssh_key_analyzer import SSHKeyAnalyzer
from core.systemd_timer_analyzer import SystemdTimerAnalyzer
from response.response_engine import ResponseEngine


LOG_FILE = Path("logs/persistence_events.jsonl")


EVENT_MAPPING = {
    ("systemd_service", "CREATED"): "service_created",
    ("cron", "MODIFIED"): "cron_modified",
    ("shell_startup", "MODIFIED"): "startup_modified",
    ("ssh_keys", "CREATED"): "ssh_key_added",
    ("systemd_timer", "CREATED"): "timer_created",
}


class PersistenceMonitor(FileSystemEventHandler):

    def __init__(self):
        super().__init__()

        self.matcher = DetectionMatcher()
        self.authorization_engine = AuthorizationEngine()
        self.systemd_analyzer = SystemdAnalyzer()
        self.shell_startup_analyzer = ShellStartupAnalyzer()
        self.cron_analyzer = CronAnalyzer()
        self.ssh_key_analyzer = SSHKeyAnalyzer()
        self.systemd_timer_analyzer = SystemdTimerAnalyzer()
        self.response_engine = ResponseEngine()

    def log_event(self, event_type, path):

        original_path = str(path)
        absolute_path = os.path.abspath(path)

        path_category = classify_path(absolute_path)

        matcher_event_name = EVENT_MAPPING.get(
            (path_category, event_type)
        )

        # Authorization evaluation
        authorization_event = {
            "event": matcher_event_name,
            "path": absolute_path,
            "category": path_category
        }

        authorization_status = (
            self.authorization_engine.evaluate(authorization_event)
            if matcher_event_name is not None
            else "unknown"
        )

        authorized = {
            "authorized": True,
            "unauthorized": False,
            "unknown": None
        }[authorization_status]

        # Existing detection matcher
        matcher_event = {
            "event": matcher_event_name,
            "authorized": authorized,
            "path": absolute_path,
            "category": path_category,
            "evidence": "Filesystem change detected"
        }

        # Additional Systemd analysis
        systemd_analysis = None

        if (
            path_category == "systemd_service"
            and event_type in {"CREATED", "MODIFIED", "MOVED"}
        ):
            systemd_analysis = self.systemd_analyzer.analyze(
                absolute_path
            )

        # Additional Cron analysis
        cron_analysis = None

        if (
            path_category == "cron"
            and event_type in {"CREATED", "MODIFIED", "MOVED"}
        ):
            cron_analysis = self.cron_analyzer.analyze(
                absolute_path
            )

        # Additional Shell Startup analysis
        shell_startup_analysis = None

        if (
            path_category == "shell_startup"
            and event_type in {"CREATED", "MODIFIED", "MOVED"}
        ):
            shell_startup_analysis = self.shell_startup_analyzer.analyze(
                absolute_path
            )

        # Additional SSH authorized_keys analysis
        ssh_analysis = None

        if (
            path_category == "ssh_keys"
            and event_type in {"CREATED", "MODIFIED", "MOVED"}
        ):
            ssh_analysis = self.ssh_key_analyzer.analyze(
                absolute_path
            )

        # Additional Systemd Timer analysis
        timer_analysis = None

        if (
            path_category == "systemd_timer"
            and event_type in {"CREATED", "MODIFIED", "MOVED"}
        ):
            timer_analysis = self.systemd_timer_analyzer.analyze(
                absolute_path
            )

        # Attach the relevant analyzer result before detection matching
        analysis_by_category = {
            "systemd_service": systemd_analysis,
            "cron": cron_analysis,
            "shell_startup": shell_startup_analysis,
            "ssh_keys": ssh_analysis,
            "systemd_timer": timer_analysis,
        }

        analysis_result = analysis_by_category.get(path_category)
        matcher_event["analysis"] = analysis_result

        # Run detection matcher after analysis is available
        matches = (
            self.matcher.match_event(matcher_event)
            if matcher_event_name is not None
            and authorized is not None
            else []
        )

        # Determine event status using existing logic
        if path_category == "unknown":
            status = "unclassified"

        elif authorization_status == "authorized":
            status = "authorized"

        elif authorization_status == "unauthorized":
            status = (
                "threat_detected" if matches
                else "unauthorized_review_required"
            )

        else:
            status = "review_required"

        # Generate safe response actions from detection matches
        response_actions = self.response_engine.process(
            matches,
            {
                "event": matcher_event_name,
                "path": absolute_path,
                "status": status,
            },
        )

        # Build event record
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "category": path_category,
            "event": event_type,
            "matcher_event": matcher_event_name,
            "path": absolute_path,
            "original_path": original_path,
            "authorization_status": authorization_status,
            "authorized": authorized,
            "status": status,
            "matches": matches,
            "response_actions": response_actions,
            "evidence": matcher_event["evidence"],
            "systemd_analysis": systemd_analysis,
            "shell_startup_analysis": shell_startup_analysis,
            "cron_analysis": cron_analysis,
            "ssh_analysis": ssh_analysis,
            "timer_analysis": timer_analysis
        }

        # Save JSONL event
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

        print(json.dumps(record, indent=4))

    def on_created(self, event):
        if not event.is_directory:
            self.log_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.log_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.log_event("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.log_event("MOVED", event.dest_path)


def main():

    target = Path("tests/watch_target")
    target.mkdir(parents=True, exist_ok=True)

    observer = Observer()
    handler = PersistenceMonitor()

    observer.schedule(handler, str(target), recursive=True)
    observer.start()

    print("PersistenceGuard started!")
    print(f"Monitoring: {target.resolve()}")
    print("Press CTRL+C to stop.")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping monitor...")
        observer.stop()

    observer.join()


if __name__ == "__main__":
    main()
