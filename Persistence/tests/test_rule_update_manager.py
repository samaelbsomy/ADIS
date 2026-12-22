import json
import shutil
import tempfile

from pathlib import Path

from core.rule_update_manager import RuleUpdateManager


BASE = Path(__file__).resolve().parent.parent
SOURCE_RULES = BASE / "rules/persistence_rules.json"
SOURCE_SCHEMA = BASE / "rules/rule_schema.json"


def read_json(path):
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def write_json(path, data):
    with Path(path).open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


def check(name, condition):
    passed = bool(condition)
    print(name, "PASS" if passed else "FAIL")

    if not passed:
        raise AssertionError(name)


with tempfile.TemporaryDirectory() as directory:

    root = Path(directory)

    rules_path = root / "rules/persistence_rules.json"
    schema_path = root / "rules/rule_schema.json"
    backup_dir = root / "backups"
    history_path = root / "logs/history.jsonl"
    candidate_path = root / "candidate.json"

    rules_path.parent.mkdir(parents=True)

    shutil.copy2(SOURCE_RULES, rules_path)
    shutil.copy2(SOURCE_SCHEMA, schema_path)

    manager = RuleUpdateManager(
        rules_path=rules_path,
        schema_path=schema_path,
        backup_dir=backup_dir,
        history_path=history_path
    )

    original = read_json(rules_path)
    original_version = original["rules_version"]

    # 1. Version format validation
    valid_versions = ["1.0.0", "2.10.3", "0.1.0"]

    for version in valid_versions:
        version_candidate = json.loads(json.dumps(original))
        version_candidate["rules_version"] = version

        check(
            f"Valid rules_version accepted: {version}",
            manager.validate_document(version_candidate),
        )

    invalid_versions = [
        "1.0",
        "1.0.0-beta",
        "abc",
        "01.0.0",
        "1.00.0",
        "1.0.00",
        "",
    ]

    for version in invalid_versions:
        version_candidate = json.loads(json.dumps(original))
        version_candidate["rules_version"] = version

        before_version_rejection = rules_path.read_bytes()
        write_json(candidate_path, version_candidate)

        result = manager.update(candidate_path)

        check(
            f"Invalid rules_version rejected: {version!r}",
            not result,
        )
        check(
            f"Active rules unchanged for version: {version!r}",
            rules_path.read_bytes() == before_version_rejection,
        )


    # 1. Valid update
    candidate = json.loads(json.dumps(original))
    candidate["rules_version"] = "1.0.1"

    write_json(candidate_path, candidate)

    update_result = manager.update(candidate_path)

    check("Valid update accepted", update_result)
    check(
        "New version installed",
        read_json(rules_path)["rules_version"] == "1.0.1"
    )

    backups = list(backup_dir.glob("persistence_rules_*.json"))

    check("Backup created", len(backups) == 1)
    check(
        "Backup contains original version",
        read_json(backups[0])["rules_version"] == original_version
    )

    # 2. Invalid update must not change active rules
    before_invalid = rules_path.read_bytes()

    invalid_candidate = json.loads(json.dumps(candidate))
    invalid_candidate["rules"][0]["enabled"] = "not-a-boolean"

    write_json(candidate_path, invalid_candidate)

    invalid_result = manager.update(candidate_path)

    check("Invalid update rejected", not invalid_result)
    check(
        "Active rules unchanged after rejection",
        rules_path.read_bytes() == before_invalid
    )

    # 3. Rollback
    rollback_result = manager.rollback(backups[0])

    check("Rollback successful", rollback_result)
    check(
        "Original version restored",
        read_json(rules_path)["rules_version"] == original_version
    )

    # 4. History
    history = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
    ]

    check("Update and rollback recorded", len(history) == 2)
    check(
        "History actions correct",
        [item["action"] for item in history] == ["update", "rollback"]
    )

    # 5. Directory fsync failure after successful replacement.
    import core.rule_update_manager as update_module

    fsync_failure_candidate = json.loads(json.dumps(original))
    fsync_failure_candidate["rules_version"] = "1.0.3"
    write_json(candidate_path, fsync_failure_candidate)

    original_fsync = update_module.os.fsync
    fsync_calls = {"count": 0}

    def fail_directory_fsync(fd):
        fsync_calls["count"] += 1

        if fsync_calls["count"] == 2:
            raise OSError("Simulated directory fsync failure")

        return original_fsync(fd)

    update_module.os.fsync = fail_directory_fsync

    try:
        fsync_failure_result = manager.update(candidate_path)
    finally:
        update_module.os.fsync = original_fsync

    check(
        "Update succeeds when directory fsync fails",
        fsync_failure_result
        and read_json(rules_path)["rules_version"] == "1.0.3",
    )
    check(
        "Directory fsync failure reported",
        any(
            "directory fsync failed" in error.lower()
            for error in manager.errors
        ),
    )

    # 5. History failure after a successful update.
    history_failure_candidate = json.loads(
        json.dumps(original)
    )
    history_failure_candidate["rules_version"] = "1.0.2"
    write_json(candidate_path, history_failure_candidate)

    original_record_history = manager.record_history

    def fail_history(*args, **kwargs):
        raise OSError("Simulated history write failure")

    manager.record_history = fail_history

    failed_history_update_result = manager.update(candidate_path)

    check(
        "Update succeeds when history recording fails",
        failed_history_update_result
        and read_json(rules_path)["rules_version"] == "1.0.2",
    )
    check(
        "Update history failure reported",
        any(
            "history recording failed" in error.lower()
            for error in manager.errors
        ),
    )

    # 6. History failure after a successful rollback.
    manager.record_history = original_record_history

    rollback_backup = backup_dir / "persistence_rules_rollback_test.json"
    shutil.copy2(backups[0], rollback_backup)

    manager.record_history = fail_history

    failed_history_rollback_result = manager.rollback(
        rollback_backup
    )

    check(
        "Rollback succeeds when history recording fails",
        failed_history_rollback_result
        and read_json(rules_path)["rules_version"] == original_version,
    )
    check(
        "Rollback history failure reported",
        any(
            "history recording failed" in error.lower()
            for error in manager.errors
        ),
    )

    manager.record_history = original_record_history

print("\nRule Update Manager Test Summary")
print("--------------------------------")
print("All tests passed.")
