from modules.process_lineage.builder import build_lineage


def lifecycle(event_id, timestamp, parent, child, creation_type="process"):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "parent_task_id": parent,
        "child_task_id": child,
        "creation_type": creation_type,
        "syscall": "clone3" if creation_type == "unknown" else "clone",
        "success": True,
        "auid": "1000",
        "session_id": "3",
    }


def process(event_id, timestamp, pid, ppid, executable):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "pid": pid,
        "ppid": ppid,
        "auid": 1000,
        "session_id": 3,
        "executable": executable,
        "command_line": executable,
        "execution_status": "success",
    }


def privilege(event_id, timestamp, pid):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "pid": pid,
        "success": True,
        "syscall": "setresuid",
        "auid": 1000,
        "session_id": 3,
    }


def find_task(result, pid, origin=None):
    matches = [
        task for task in result["tasks"]
        if task["pid"] == pid
        and (origin is None or task["origin"] == origin)
    ]
    return matches


def test_process_execution_matches_lifecycle_child():
    result = build_lineage(
        [process("EXEC-1", 10.1, 200, 100, "/usr/bin/sudo")],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]

    assert len(task["executions"]) == 1
    assert task["executions"][0]["association_status"] == (
        "lifecycle_identity_and_parent_match"
    )


def test_multiple_exec_events_belong_to_same_task():
    result = build_lineage(
        [
            process("EXEC-1", 10.1, 200, 100, "/usr/bin/sudo"),
            process("EXEC-2", 10.5, 200, 100, "/usr/sbin/ausearch"),
        ],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]

    assert len(task["executions"]) == 2
    assert task["executions"][0]["executable"] == "/usr/bin/sudo"
    assert task["executions"][1]["executable"] == "/usr/sbin/ausearch"


def test_privilege_event_matches_existing_task():
    result = build_lineage(
        [process("EXEC-1", 10.1, 200, 100, "/usr/bin/sudo")],
        [privilege("PRIV-1", 10.2, 200)],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]

    assert len(task["privilege_events"]) == 1
    assert task["privilege_events"][0]["event_reference"] == "PRIV-1"


def test_unknown_clone3_creation_type_is_preserved():
    result = build_lineage(
        [],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200, "unknown")],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]

    assert task["creation_type"] == "unknown"


def test_process_without_lifecycle_is_preserved_as_observed():
    result = build_lineage(
        [process("EXEC-1", 10.0, 200, 100, "/usr/bin/example")],
        [],
        [],
    )

    task = find_task(
        result,
        200,
        "observed_without_creation_event",
    )[0]

    assert len(task["executions"]) == 1
    assert task["executions"][0]["association_status"] == (
        "observed_without_lifecycle_match"
    )


def test_pid_reuse_creates_separate_task_instances():
    result = build_lineage(
        [process("EXEC-2", 21.0, 200, 300, "/usr/bin/new-task")],
        [],
        [
            lifecycle("LIFE-1", 10.0, 100, 200),
            lifecycle("LIFE-2", 20.0, 300, 200),
        ],
    )

    tasks = find_task(result, 200, "lifecycle_observed")

    assert len(tasks) == 2

    second_task = [
        task for task in tasks
        if task["creation_event_id"] == "LIFE-2"
    ][0]

    assert len(second_task["executions"]) == 1
    assert second_task["executions"][0]["event_reference"] == "EXEC-2"


def test_failed_lifecycle_event_does_not_create_task():
    failed_event = lifecycle("LIFE-FAIL", 10.0, 100, 200)
    failed_event["success"] = False

    result = build_lineage([], [], [failed_event])

    assert find_task(result, 200) == []
    assert result["relationships"] == []


def test_summary_counts_associated_events():
    result = build_lineage(
        [process("EXEC-1", 10.1, 200, 100, "/usr/bin/sudo")],
        [privilege("PRIV-1", 10.2, 200)],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    assert result["summary"]["creation_relationships"] == 1
    assert result["summary"]["process_events_associated"] == 1
    assert result["summary"]["privilege_events_associated"] == 1


def test_identity_mismatch_does_not_attach_event_to_lifecycle_task():
    event = process("EXEC-2", 10.1, 200, 100, "/usr/bin/example")
    event["auid"] = 2000

    result = build_lineage(
        [event],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    original_task = find_task(
        result, 200, "lifecycle_observed"
    )[0]

    observed_task = find_task(
        result, 200, "observed_without_creation_event"
    )[0]

    assert original_task["executions"] == []
    assert len(observed_task["executions"]) == 1
    assert observed_task["executions"][0]["association_status"] == (
        "observed_identity_mismatch"
    )


def test_parent_mismatch_is_reported_without_claiming_parent_match():
    result = build_lineage(
        [process("EXEC-1", 10.1, 200, 999, "/usr/bin/example")],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    task = find_task(
        result, 200, "lifecycle_observed"
    )[0]

    assert task["executions"][0]["association_status"] == (
        "lifecycle_identity_match_parent_mismatch"
    )


def test_session_mismatch_does_not_attach_event_to_lifecycle_task():
    event = process("EXEC-2", 10.1, 200, 100, "/usr/bin/example")
    event["session_id"] = 9

    result = build_lineage(
        [event],
        [],
        [lifecycle("LIFE-1", 10.0, 100, 200)],
    )

    original_task = find_task(
        result, 200, "lifecycle_observed"
    )[0]

    assert original_task["executions"] == []
    assert find_task(
        result, 200, "observed_without_creation_event"
    )[0]["executions"][0]["association_status"] == (
        "observed_identity_mismatch"
    )


def test_unset_audit_identity_is_normalized_as_unknown():
    event = {
        "auid": "4294967295",
        "session_id": "4294967295",
    }

    from modules.process_lineage.builder import get_identity

    assert get_identity(event) == (None, None)


def test_thread_creation_uses_creator_relationship_not_process_parent():
    result = build_lineage(
        [],
        [],
        [lifecycle("LIFE-THREAD", 10.0, 100, 200, "thread")],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]
    relationship = result["relationships"][0]

    assert task["task_type"] == "thread"
    assert task["creator_tid"] == 100
    assert task["creator_task_id"] is not None
    assert task["parent_task_id"] is None
    assert task["parent_pid"] is None

    assert relationship["relationship_type"] == "thread_creator"
    assert relationship["creator_tid"] == 100
    assert relationship["parent_task_id"] is None


def test_thread_event_does_not_use_ppid_as_creator_validation():
    result = build_lineage(
        [process("EXEC-THREAD", 10.1, 200, 999, "/usr/bin/example")],
        [],
        [lifecycle("LIFE-THREAD", 10.0, 100, 200, "thread")],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]

    assert len(task["executions"]) == 1
    assert task["executions"][0]["association_status"] == (
        "lifecycle_thread_identity_match"
    )


def test_unknown_creation_has_no_assumed_process_parent():
    result = build_lineage(
        [],
        [],
        [lifecycle("LIFE-UNKNOWN", 10.0, 100, 200, "unknown")],
    )

    task = find_task(result, 200, "lifecycle_observed")[0]
    relationship = result["relationships"][0]

    assert task["task_type"] == "unknown"
    assert task["parent_task_id"] is None
    assert relationship["relationship_type"] == "creation_unknown"
    assert relationship["parent_task_id"] is None
