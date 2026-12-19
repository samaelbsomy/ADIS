import json
import os
import select
import subprocess
import sys
import time
import threading
import queue
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[1]
BPF_SCRIPT = ROOT / "collectors/process_exec.bt"


def parse_line(line):
    fields = line.rstrip("\n").split("\t")

    try:
        if fields[0] in ("EXEC_ATTEMPT", "EXECAT_ATTEMPT"):
            if len(fields) < 7:
                return None

            return {
                "type": fields[0],
                "timestamp": int(fields[1]),
                "pid": int(fields[2]),
                "uid": int(fields[3]),
                "gid": int(fields[4]),
                "executable": fields[5],
                "argv": [x for x in fields[6:10] if x]
            }

        if fields[0] == "EXEC_SUCCESS":
            if len(fields) < 7:
                return None

            return {
                "type": fields[0],
                "timestamp": int(fields[1]),
                "pid": int(fields[2]),
                "uid": int(fields[3]),
                "gid": int(fields[4]),
                "comm": fields[5],
                "executable": fields[6]
            }

    except (ValueError, IndexError):
        return None

    return None



def read_bpftrace_output(stream, event_queue, stop_event):
    fd = stream.fileno()
    buffer = b""

    while not stop_event.is_set():
        ready, _, _ = select.select([fd], [], [], 0.25)

        if not ready:
            continue

        chunk = os.read(fd, 4096)

        if not chunk:
            break

        buffer += chunk

        while b"\n" in buffer:
            raw_line, buffer = buffer.split(b"\n", 1)
            line = raw_line.decode("utf-8", errors="replace")
            event_queue.put(line)

    if buffer:
        event_queue.put(buffer.decode("utf-8", errors="replace"))

    event_queue.put(None)


def main():
    if not BPF_SCRIPT.exists():
        print("ERROR: BPFtrace script not found.")
        return 1

    command = [
        "sudo", "-n", "bpftrace", "-q", "-B", "none", str(BPF_SCRIPT)
    ]

    print("Starting BPFtrace...")

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=None,
        bufsize=0
    )

    fd = process.stdout.fileno()

    raw_events = []
    events = []
    pending = defaultdict(list)

    malformed = 0
    attempts = 0
    successes = 0
    matched = 0
    buffer = b""
    event_queue = queue.Queue()
    stop_event = threading.Event()
    reader = None

    try:
        time.sleep(1)

        if process.poll() is not None:
            print("ERROR: BPFtrace exited unexpectedly.")
            return 1

        print("Collector is active. Starting background reader...")

        reader = threading.Thread(
            target=read_bpftrace_output,
            args=(process.stdout, event_queue, stop_event),
            daemon=True
        )
        reader.start()

        print("Running safe test commands...")

        commands = [
            ["/usr/bin/true"],
            ["/usr/bin/ls", "-d", "/tmp"],
            ["/usr/bin/python3", "-c", "print('ADIS_LIVE_TEST')"]
        ]

        for cmd in commands:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5
            )
            print(f"{cmd[0]} exit code: {result.returncode}")

        deadline = time.monotonic() + 4

        while time.monotonic() < deadline:
            try:
                line = event_queue.get(timeout=0.25)
            except queue.Empty:
                continue

            if line is None:
                break

            item = parse_line(line)

            if item is None:
                if line.strip():
                    malformed += 1
                continue

            now = datetime.now(timezone.utc).isoformat()

            raw_record = {
                "timestamp": item["timestamp"],
                "pid": item["pid"],
                "uid": item["uid"],
                "gid": item["gid"],
                "executable": item["executable"],
                "event_type": item["type"],
                "captured_at": now,
                "source": "bpftrace"
            }

            if item["type"] in ("EXEC_ATTEMPT", "EXECAT_ATTEMPT"):
                raw_record["argv"] = item["argv"]

            if item["type"] == "EXEC_SUCCESS":
                raw_record["comm"] = item["comm"]

            raw_events.append(raw_record)

            if item["type"] in ("EXEC_ATTEMPT", "EXECAT_ATTEMPT"):
                pending[item["pid"]].append(item)
                attempts += 1
                continue

            successes += 1
            candidates = pending.get(item["pid"], [])

            eligible = [
                attempt for attempt in candidates
                if 0 <= item["timestamp"] - attempt["timestamp"]
                <= 5_000_000_000
                and (
                    attempt["executable"] == item["executable"]
                    or os.path.basename(attempt["executable"])
                    == os.path.basename(item["executable"])
                )
            ]

            if eligible:
                attempt = min(
                    eligible,
                    key=lambda x: item["timestamp"] - x["timestamp"]
                )
                candidates.remove(attempt)
                argv = attempt["argv"]
                matched += 1
                correlation = "matched_attempt"
            else:
                argv = [item["comm"]]
                correlation = "success_without_matched_attempt"

            events.append({
                "event_id": f"LIVE-{successes:04d}",
                "timestamp": item["timestamp"],
                "captured_at": now,
                "pid": item["pid"],
                "uid": item["uid"],
                "gid": item["gid"],
                "executable": item["executable"],
                "comm": item["comm"],
                "argv": argv,
                "execution_status": "success",
                "source": "bpftrace",
                "correlation_status": correlation
            })

    finally:
        stop_event.set()

        if process.poll() is None:
            process.terminate()

        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

        if reader is not None:
            reader.join(timeout=3)

    raw_path = ROOT / "data/raw/process_exec_events_live.jsonl"
    events_path = ROOT / "data/processed/process_events_live.jsonl"
    findings_path = ROOT / "data/reports/process_findings_live.jsonl"

    raw_path.parent.mkdir(parents=True, exist_ok=True)
    events_path.parent.mkdir(parents=True, exist_ok=True)

    raw_path.write_text(
        "".join(json.dumps(x) + "\n" for x in raw_events),
        encoding="utf-8"
    )

    events_path.write_text(
        "".join(json.dumps(x) + "\n" for x in events),
        encoding="utf-8"
    )

    print("\n========== COLLECTION SUMMARY ==========")
    print("Raw events:", len(raw_events))
    print("Execution attempts:", attempts)
    print("Successful executions:", successes)
    print("Matched attempts:", matched)
    print("Malformed lines:", malformed)
    print("Normalized events:", len(events))

    if not events:
        print("ERROR: No successful events captured.")
        return 2

    print("\n========== RUNNING DETECTOR ==========")

    result = subprocess.run([
        sys.executable,
        str(ROOT / "modules/process_execution/detector.py"),
        "--input", str(events_path),
        "--output", str(findings_path)
    ])

    if result.returncode != 0:
        return result.returncode

    print("\n========== LIVE FINDINGS ==========")

    if findings_path.exists():
        print(findings_path.read_text(encoding="utf-8"))
    else:
        print("No findings file generated.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
