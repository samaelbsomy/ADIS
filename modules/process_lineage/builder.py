import argparse
import json
from pathlib import Path


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def to_timestamp(event):
    try:
        return float(event.get("timestamp"))
    except (TypeError, ValueError):
        return None


def normalize_identity(value):
    if value is None:
        return None

    normalized = str(value).strip()

    if normalized in {"", "4294967295", "-1", "unset", "(unset)"}:
        return None

    return normalized


def get_identity(event):
    snapshot = event.get("identity_snapshot") or {}

    auid = event.get("auid")
    session = event.get("session_id")

    if auid is None:
        auid = snapshot.get("auid")

    if session is None:
        session = snapshot.get("session_id")

    return normalize_identity(auid), normalize_identity(session)


def identities_compatible(task, auid, session_id):
    task_auid = task.get("auid")
    task_session = task.get("session_id")

    if task_auid is not None and auid is not None:
        if task_auid != auid:
            return False

    if task_session is not None and session_id is not None:
        if task_session != session_id:
            return False

    return True


def build_lineage(process_events, privilege_events, lifecycle_events):
    tasks = {}
    relationships = []
    lifecycle_by_pid = {}
    observed_tasks = {}

    def create_task(
        task_id, pid, origin, timestamp=None,
        auid=None, session_id=None
    ):
        if task_id not in tasks:
            tasks[task_id] = {
                "task_id": task_id,
                "pid": pid,
                "origin": origin,
                "task_type": "unknown",
                "created_at": timestamp,
                "creation_type": None,
                "creation_event_id": None,
                "syscall": None,
                "parent_task_id": None,
                "parent_pid": None,
                "creator_task_id": None,
                "creator_tid": None,
                "auid": auid,
                "session_id": session_id,
                "executions": [],
                "privilege_events": [],
            }

        return tasks[task_id]

    def resolve_task(pid, timestamp, auid, session_id):
        candidates = [
            tasks[task_id]
            for task_id in lifecycle_by_pid.get(pid, [])
            if tasks[task_id]["created_at"] <= timestamp
        ]

        candidates.sort(
            key=lambda task: task["created_at"],
            reverse=True,
        )

        for candidate in candidates:
            if identities_compatible(candidate, auid, session_id):
                return candidate, "lifecycle_identity_match"

        key = (pid, auid, session_id)

        if key not in observed_tasks:
            task_id = f"observed:{pid}:{len(observed_tasks) + 1}"

            observed_tasks[key] = create_task(
                task_id,
                pid,
                "observed_without_creation_event",
                auid=auid,
                session_id=session_id,
            )

        if candidates:
            return observed_tasks[key], "observed_identity_mismatch"

        return observed_tasks[key], "observed_without_lifecycle_match"

    valid_lifecycle = []

    for event in lifecycle_events:
        if not event.get("success"):
            continue

        child_pid = to_int(event.get("child_task_id"))
        creator_tid = to_int(event.get("parent_task_id"))
        timestamp = to_timestamp(event)

        if child_pid is None or creator_tid is None or timestamp is None:
            continue

        valid_lifecycle.append(
            (timestamp, event, child_pid, creator_tid)
        )

    valid_lifecycle.sort(key=lambda item: item[0])

    for timestamp, event, child_pid, creator_tid in valid_lifecycle:
        auid, session_id = get_identity(event)
        event_id = event.get("event_id", "unknown")

        creator_task, _ = resolve_task(
            creator_tid, timestamp, auid, session_id
        )

        creation_type = event.get("creation_type", "unknown")

        if creation_type not in {"process", "thread"}:
            creation_type = "unknown"

        task_id = f"task:{child_pid}:{event_id}"

        task = create_task(
            task_id,
            child_pid,
            "lifecycle_observed",
            timestamp,
            auid,
            session_id,
        )

        task["task_type"] = creation_type
        task["creation_type"] = creation_type
        task["creation_event_id"] = event_id
        task["syscall"] = event.get("syscall")
        task["creator_tid"] = creator_tid
        task["creator_task_id"] = creator_task["task_id"]

        if creation_type == "process":
            task["parent_task_id"] = creator_task["task_id"]
            task["parent_pid"] = creator_tid

        lifecycle_by_pid.setdefault(child_pid, []).append(task_id)

        if creation_type == "process":
            relationship_type = "process_parent"
            relationship_status = "lifecycle_observed"
            parent_task_id = creator_task["task_id"]

        elif creation_type == "thread":
            relationship_type = "thread_creator"
            relationship_status = "thread_creation_observed"
            parent_task_id = None

        else:
            relationship_type = "creation_unknown"
            relationship_status = "creator_observed_type_unknown"
            parent_task_id = None

        relationships.append({
            "parent_task_id": parent_task_id,
            "creator_task_id": creator_task["task_id"],
            "creator_tid": creator_tid,
            "child_task_id": task_id,
            "event_reference": event_id,
            "relationship": "created",
            "relationship_type": relationship_type,
            "creation_type": creation_type,
            "status": relationship_status,
        })

    def associate_event(event):
        pid = to_int(event.get("pid"))
        timestamp = to_timestamp(event)

        if pid is None or timestamp is None:
            return None, "invalid_pid_or_timestamp"

        auid, session_id = get_identity(event)

        task, status = resolve_task(
            pid, timestamp, auid, session_id
        )

        if task["origin"] == "lifecycle_observed":
            if task["task_type"] == "process":
                observed_parent = to_int(event.get("ppid"))
                expected_parent = task.get("parent_pid")

                if (
                    observed_parent is not None
                    and expected_parent is not None
                ):
                    if observed_parent == expected_parent:
                        status = "lifecycle_identity_and_parent_match"
                    else:
                        status = "lifecycle_identity_match_parent_mismatch"

                elif status == "lifecycle_identity_match":
                    status = "lifecycle_identity_match_parent_unavailable"

            elif task["task_type"] == "thread":
                status = "lifecycle_thread_identity_match"

            else:
                status = "lifecycle_identity_match_type_unknown"

        return task, status

    def event_sort_key(event):
        timestamp = to_timestamp(event)
        return timestamp if timestamp is not None else float("inf")

    for event in sorted(process_events, key=event_sort_key):
        task, status = associate_event(event)

        if task is None:
            continue

        task["executions"].append({
            "event_reference": event.get("event_id"),
            "timestamp": to_timestamp(event),
            "executable": event.get("executable"),
            "command_line": event.get("command_line"),
            "execution_status": event.get("execution_status"),
            "association_status": status,
        })

    for event in sorted(privilege_events, key=event_sort_key):
        task, status = associate_event(event)

        if task is None:
            continue

        task["privilege_events"].append({
            "event_reference": event.get("event_id"),
            "timestamp": to_timestamp(event),
            "syscall": event.get("syscall"),
            "success": event.get("success"),
            "association_status": status,
        })

    return {
        "tasks": list(tasks.values()),
        "relationships": relationships,
        "summary": {
            "tasks": len(tasks),
            "creation_relationships": len(relationships),
            "process_events_associated": sum(
                len(task["executions"]) for task in tasks.values()
            ),
            "privilege_events_associated": sum(
                len(task["privilege_events"]) for task in tasks.values()
            ),
        },
    }


def load_jsonl(path):
    events = []

    with Path(path).open(encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(json.loads(line))

    return events


def process_files(
    process_path, privilege_path, lifecycle_path, output_path
):
    result = build_lineage(
        load_jsonl(process_path),
        load_jsonl(privilege_path),
        load_jsonl(lifecycle_path),
    )

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")

    result["output_file"] = str(output)
    return result


def main():
    parser = argparse.ArgumentParser(
        description="ADIS Process Lineage Builder"
    )

    parser.add_argument("--process-events", required=True)
    parser.add_argument("--privilege-events", required=True)
    parser.add_argument("--lifecycle-events", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    result = process_files(
        args.process_events,
        args.privilege_events,
        args.lifecycle_events,
        args.output,
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
