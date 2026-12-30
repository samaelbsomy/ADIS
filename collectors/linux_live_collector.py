#!/usr/bin/env python3
"""Collect Linux audit, authentication, file, and optional conntrack events.

All output uses the ADIS unified JSONL envelope: {"source": ..., "event": ...}.
Detection remains separate; this process only observes and appends telemetry.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collectors.auditd_parser import (  # noqa: E402
    normalize_event as normalize_process,
    normalize_lifecycle_event,
    parse_record,
)
from modules.authentication_attacks.parser import parse_line as parse_auth_line  # noqa: E402
from modules.privilege_escalation.parser import (  # noqa: E402
    normalize_privilege_event,
)
from Persistence.core.path_classifier import classify_path  # noqa: E402


PERSISTENCE_EVENTS = {
    ("systemd_service", "created"): ("systemd", "service_created"),
    ("systemd_timer", "created"): ("systemd_timer", "timer_created"),
    ("cron", "modified"): ("cron", "cron_modified"),
    ("shell_startup", "modified"): ("shell_startup", "startup_modified"),
    ("ssh_keys", "created"): ("ssh_keys", "ssh_key_added"),
}

FILE_EVENT_TYPES = {
    "created": ("file_created", "create"),
    "modified": ("file_modified", "modify"),
    "deleted": ("file_deleted", "delete"),
    "moved": ("file_replaced", "replace"),
}

CONNTRACK_TOKEN = re.compile(r"\b(src|dst|sport|dport)=([^\s]+)")


def audit_group_envelopes(records):
    """Normalize one audit serial into the supported ADIS event streams."""
    if not records:
        return []
    normalizers = (
        ("process", normalize_process),
        ("privilege", normalize_privilege_event),
        ("lifecycle", normalize_lifecycle_event),
    )
    output = []
    for source, normalizer in normalizers:
        event = normalizer(records)
        if event is not None:
            output.append({"source": source, "event": event})
    return output


def parse_conntrack_line(line, local_ips=()):
    """Convert one conntrack text record to the network detector contract."""
    protocol_match = re.search(r"\[(?:NEW|UPDATE|DESTROY)\]\s+(tcp|udp|icmp|icmpv6)\b", line, re.I)
    if not protocol_match:
        return None
    values = {}
    for name, value in CONNTRACK_TOKEN.findall(line):
        values.setdefault(name, value)
    source_ip, destination_ip = values.get("src"), values.get("dst")
    if not source_ip or not destination_ip:
        return None
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in source_ip else socket.AF_INET, source_ip)
        socket.inet_pton(socket.AF_INET6 if ":" in destination_ip else socket.AF_INET, destination_ip)
    except OSError:
        return None

    source_local = source_ip in set(local_ips)
    destination_local = destination_ip in set(local_ips)
    direction = "internal" if source_local and destination_local else (
        "outbound" if source_local else "inbound" if destination_local else "unknown"
    )
    state = "closed" if "[DESTROY]" in line else "attempted" if "[NEW]" in line else "established"
    raw_protocol = protocol_match.group(1).upper()
    protocol = "ICMP" if raw_protocol.startswith("ICMP") else raw_protocol
    event = {
        "event_id": f"NET-LIVE-{uuid.uuid4().hex}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "connection",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "direction": direction,
        "connection_status": state,
    }
    for field in ("sport", "dport"):
        if values.get(field, "").isdigit():
            event["source_port" if field == "sport" else "destination_port"] = int(values[field])
    return {"source": "network", "event": event}


def parse_journal_auth_record(line):
    """Normalize an auth-relevant journald JSON record through the auth parser."""
    try:
        record = json.loads(line)
        timestamp = float(record["__REALTIME_TIMESTAMP"]) / 1_000_000
        message = record.get("MESSAGE", "")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None
    process = record.get("SYSLOG_IDENTIFIER") or record.get("_COMM") or "unknown"
    pid = record.get("_PID")
    host = record.get("_HOSTNAME") or "localhost"
    iso_time = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    suffix = f"[{pid}]" if str(pid).isdigit() else ""
    event = parse_auth_line(f"{iso_time} {host} {process}{suffix}: {message}")
    if event is not None:
        event["timestamp"] = timestamp
        event["source"] = "journald"
    return event


def file_event_envelopes(event_type, path):
    """Create file activity and, for known persistence paths, review events."""
    path = str(Path(path).resolve())
    kind = event_type.casefold()
    mapped = FILE_EVENT_TYPES.get(kind)
    if mapped is None:
        return []
    file_type, operation = mapped
    file_event = {
        "event_id": f"FILE-EVT-{uuid.uuid4().int}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": file_type,
        "operation": operation,
        "file_path": path,
        "evidence": ["Linux filesystem notification"],
    }
    output = [{"source": "file_activity", "event": file_event}]
    category = classify_path(path)
    persistence = PERSISTENCE_EVENTS.get((category, kind))
    if persistence:
        persistence_category, matcher_event = persistence
        output.append({
            "source": "persistence",
            "event": {
                "event_id": f"PERSIST-LIVE-{uuid.uuid4().hex}",
                "timestamp": file_event["timestamp"],
                "category": persistence_category,
                "event": matcher_event,
                "path": path,
                "authorized": None,
                "authorization_status": "unknown",
            },
        })
    return output


class EventWriter:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.stream = self.path.open("a", encoding="utf-8", buffering=1)

    def write(self, envelope):
        with self.lock:
            self.stream.write(json.dumps(envelope, ensure_ascii=False) + "\n")
            self.stream.flush()

    def close(self):
        with self.lock:
            self.stream.close()


def follow_file(path, callback, stop_event, from_start=False, poll_interval=0.25):
    """Follow an existing Linux log and recover from truncation/rotation."""
    path = Path(path)
    stream = None
    identity = None
    position = 0
    while not stop_event.is_set():
        try:
            stat = path.stat()
            current_identity = (stat.st_dev, stat.st_ino)
            if stream is None or current_identity != identity or stat.st_size < position:
                if stream is not None:
                    stream.close()
                stream = path.open("r", encoding="utf-8", errors="replace")
                identity = current_identity
                position = 0 if from_start else stat.st_size
                stream.seek(position)
            line = stream.readline()
            if line:
                position = stream.tell()
                callback(line.rstrip("\n"))
            else:
                time.sleep(poll_interval)
        except FileNotFoundError:
            if stream is not None:
                stream.close()
                stream = None
                identity = None
            time.sleep(poll_interval)
    if stream is not None:
        stream.close()


class AuditTail:
    def __init__(self, writer):
        self.writer = writer
        self.serial = None
        self.records = []

    def feed_line(self, line):
        record = parse_record(line)
        if record is None:
            return
        if self.serial is not None and record["serial"] != self.serial:
            for envelope in audit_group_envelopes(self.records):
                self.writer.write(envelope)
            self.records = []
        self.serial = record["serial"]
        self.records.append(record)

    def flush(self):
        for envelope in audit_group_envelopes(self.records):
            self.writer.write(envelope)
        self.records = []


class FileWatcher(FileSystemEventHandler):
    def __init__(self, writer):
        self.writer = writer

    def _emit(self, kind, path):
        for envelope in file_event_envelopes(kind, path):
            self.writer.write(envelope)

    def on_created(self, event):
        if not event.is_directory:
            self._emit("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._emit("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._emit("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._emit("moved", event.dest_path)


def local_addresses():
    addresses = set()
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None):
            addresses.add(item[4][0])
    except OSError:
        pass
    return addresses


def run_conntrack(writer, stop_event):
    try:
        process = subprocess.Popen(
            ["conntrack", "-E", "-o", "timestamp"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
    except OSError as error:
        print(f"ADIS network collection unavailable: {error}", file=sys.stderr, flush=True)
        return
    try:
        while not stop_event.is_set() and process.poll() is None:
            line = process.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            envelope = parse_conntrack_line(line, local_addresses())
            if envelope:
                writer.write(envelope)
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_journal_auth(writer, stop_event):
    try:
        process = subprocess.Popen(
            ["journalctl", "--follow", "--output=json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
    except OSError as error:
        print(f"ADIS journald authentication collection unavailable: {error}", file=sys.stderr, flush=True)
        return
    try:
        while not stop_event.is_set() and process.poll() is None:
            line = process.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            event = parse_journal_auth_record(line)
            if event:
                event["event_id"] = f"AUTH-LIVE-{uuid.uuid4().hex}"
                writer.write({"source": "authentication", "event": event})
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("/var/lib/adis/events/unified_events.jsonl"))
    parser.add_argument("--audit-log", type=Path, default=Path("/var/log/audit/audit.log"))
    parser.add_argument("--auth-log", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--watch-path", type=Path, action="append", default=[])
    parser.add_argument("--network", action="store_true", help="Collect conntrack flow events (needs conntrack and CAP_NET_ADMIN).")
    parser.add_argument("--from-start", action="store_true", help="Read existing logs from byte zero; default follows only new entries.")
    args = parser.parse_args(argv)

    writer = EventWriter(args.output)
    stop_event = threading.Event()
    audit_tail = AuditTail(writer)
    threads = []

    def audit_callback(line):
        audit_tail.feed_line(line)

    def auth_callback(line):
        event = parse_auth_line(line)
        if event:
            event["event_id"] = f"AUTH-LIVE-{uuid.uuid4().hex}"
            writer.write({"source": "authentication", "event": event})

    for path, callback in ((args.audit_log, audit_callback),):
        thread = threading.Thread(
            target=follow_file,
            args=(path, callback, stop_event, args.from_start),
            name=f"follow-{path.name}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)

    auth_thread = threading.Thread(
        target=(follow_file if args.auth_log.exists() else run_journal_auth),
        args=(args.auth_log, auth_callback, stop_event, args.from_start)
        if args.auth_log.exists()
        else (writer, stop_event),
        name="follow-authentication",
        daemon=True,
    )
    auth_thread.start()
    threads.append(auth_thread)

    observer = Observer()
    for path in args.watch_path:
        if not path.exists():
            print(f"ADIS watch path does not exist; skipped: {path}", file=sys.stderr, flush=True)
            continue
        try:
            observer.schedule(FileWatcher(writer), str(path), recursive=path.is_dir())
        except OSError as error:
            print(f"ADIS cannot watch {path}: {error}", file=sys.stderr, flush=True)
    observer.start()

    network_thread = None
    if args.network:
        network_thread = threading.Thread(target=run_conntrack, args=(writer, stop_event), daemon=True)
        network_thread.start()

    print(json.dumps({
        "system": "ADIS Linux event collector",
        "status": "running",
        "output": str(args.output),
        "audit_log": str(args.audit_log),
        "auth_log": str(args.auth_log),
        "watch_paths": [str(path) for path in args.watch_path],
        "network": args.network,
    }), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        observer.stop()
        observer.join(timeout=3)
        for thread in threads:
            thread.join(timeout=3)
        if network_thread:
            network_thread.join(timeout=3)
        audit_tail.flush()
        writer.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
