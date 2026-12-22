import tempfile

from pathlib import Path

from core.cron_analyzer import CronAnalyzer, MAX_CRON_FILE_SIZE


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    if not condition:
        raise AssertionError(name)


def write_file(path, content, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)
    return path


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    analyzer = CronAnalyzer()

    # Normal user crontab.
    normal = write_file(
        root / "user_crontab",
        "*/5 * * * * /usr/bin/python3 /opt/task.py\n",
    )

    result = analyzer.analyze(normal)

    check(
        "Normal crontab analyzed",
        result["analysis_status"] == "analyzed",
    )
    check(
        "Normal crontab entry extracted",
        result["entries_analyzed"] == 1,
    )
    check(
        "Normal crontab has low risk",
        result["risk_level"] == "low",
    )

    # Reboot schedule.
    reboot = write_file(
        root / "reboot_crontab",
        "@reboot /usr/bin/python3 /opt/start.py\n",
    )

    result = analyzer.analyze(reboot)

    check(
        "@reboot schedule detected",
        "cron_reboot_schedule" in result["indicators"],
    )

    # /etc/cron.d format.
    cron_d = root / "cron.d" / "test-job"
    write_file(
        cron_d,
        "*/5 * * * * root /usr/bin/python3 /opt/task.py\n",
    )

    result = analyzer.analyze(cron_d)

    check(
        "System cron.d file analyzed",
        result["analysis_status"] == "analyzed",
    )
    check(
        "Cron.d user field excluded from command",
        result["entries_analyzed"] == 1,
    )

    # Temporary executable.
    temporary = write_file(
        root / "temporary_crontab",
        "*/5 * * * * /tmp/agent\n",
    )

    result = analyzer.analyze(temporary)

    check(
        "Temporary executable detected",
        "cron_uses_temporary_executable" in result["indicators"],
    )
    check(
        "Temporary executable gives high risk",
        result["risk_level"] == "high",
    )

    # Suspicious executable.
    curl_job = write_file(
        root / "curl_crontab",
        "*/5 * * * * /usr/bin/curl https://example.invalid/file\n",
    )

    result = analyzer.analyze(curl_job)

    check(
        "Curl executable detected",
        "cron_uses_network_or_encoding_tool" in result["indicators"],
    )

    # Tool name in an ordinary argument must not trigger detection.
    argument_job = write_file(
        root / "argument_crontab",
        "*/5 * * * * /usr/bin/python3 /opt/curl\n",
    )

    result = analyzer.analyze(argument_job)

    check(
        "Tool name in argument not flagged",
        "cron_uses_network_or_encoding_tool" not in result["indicators"],
    )

    # Cron daily script.
    cron_daily = root / "cron.daily" / "backup"
    write_file(
        cron_daily,
        "#!/bin/sh\n"
        "/usr/bin/curl https://example.invalid/payload\n",
        mode=0o755,
    )

    result = analyzer.analyze(cron_daily)

    check(
        "Cron daily script analyzed",
        result["analysis_status"] == "analyzed",
    )
    check(
        "Cron daily command extracted",
        result["entries_analyzed"] == 1,
    )
    check(
        "Cron daily suspicious tool detected",
        "cron_uses_network_or_encoding_tool" in result["indicators"],
    )

    # Benign cron daily script.
    benign_script = root / "cron.daily" / "cleanup"
    write_file(
        benign_script,
        "#!/bin/sh\n"
        "/usr/bin/find /var/log -type f -name '*.old' -delete\n",
        mode=0o755,
    )

    result = analyzer.analyze(benign_script)

    check(
        "Benign cron daily script analyzed",
        result["analysis_status"] == "analyzed",
    )
    check(
        "Benign cron daily script has low risk",
        result["risk_level"] == "low",
    )

    # World-writable file.
    writable = write_file(
        root / "writable_crontab",
        "*/5 * * * * /usr/bin/true\n",
        mode=0o666,
    )

    result = analyzer.analyze(writable)

    check(
        "World-writable Cron file detected",
        "cron_file_is_world_writable" in result["indicators"],
    )

    # Symbolic link must not be followed.
    target = write_file(
        root / "target_crontab",
        "*/5 * * * * /usr/bin/true\n",
    )
    link = root / "linked_crontab"

    try:
        link.symlink_to(target)

        result = analyzer.analyze(link)

        check(
            "Symbolic link rejected",
            result["analysis_status"] == "rejected",
        )
    except OSError:
        print("Symbolic link test SKIPPED")

    # Directory must be rejected.
    directory_path = root / "cron_directory"
    directory_path.mkdir()

    result = analyzer.analyze(directory_path)

    check(
        "Directory rejected",
        result["analysis_status"] == "rejected",
    )

    # Oversized file must be rejected.
    oversized = root / "oversized_crontab"
    oversized.write_bytes(b"A" * (MAX_CRON_FILE_SIZE + 1))

    result = analyzer.analyze(oversized)

    check(
        "Oversized Cron file rejected",
        result["analysis_status"] == "rejected",
    )

print("\nALL CRON ANALYZER TESTS PASSED")
