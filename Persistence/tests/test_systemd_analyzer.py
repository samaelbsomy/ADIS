import os
import stat
import tempfile

from pathlib import Path

from core.systemd_analyzer import SystemdAnalyzer


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    if not condition:
        raise AssertionError(name)


with tempfile.TemporaryDirectory() as directory:

    root = Path(directory)
    analyzer = SystemdAnalyzer()

    # Temporary path classification and traversal normalization tests.
    check(
        "Direct /tmp path detected",
        analyzer._is_temporary_path("/tmp/malware"),
    )

    check(
        "Direct /var/tmp path detected",
        analyzer._is_temporary_path("/var/tmp/payload"),
    )

    check(
        "Direct /dev/shm path detected",
        analyzer._is_temporary_path("/dev/shm/payload"),
    )

    check(
        "Traversal out of /tmp not classified as temporary",
        not analyzer._is_temporary_path("/tmp/../etc/example"),
    )

    check(
        "Traversal out of /var/tmp not classified as temporary",
        not analyzer._is_temporary_path("/var/tmp/../usr/bin/example"),
    )

    # Suspicious service: temporary executable and working directory.
    suspicious = root / "suspicious.service"
    suspicious.write_text(
        "[Unit]\n"
        "Description=Test Service\n"
        "[Service]\n"
        "ExecStart=/tmp/unknown-agent\n"
        "User=root\n"
        "Group=root\n"
        "WorkingDirectory=/tmp\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        encoding="utf-8",
    )

    result = analyzer.analyze(suspicious)

    check(
        "Service file analyzed",
        result["analysis_status"] == "analyzed",
    )

    check(
        "ExecStart extracted",
        result["service"].get("ExecStart") == ["/tmp/unknown-agent"],
    )

    check(
        "User extracted",
        result["service"].get("User") == "root",
    )

    check(
        "Temporary executable detected",
        "execstart_uses_temporary_location" in result["indicators"],
    )

    check(
        "Temporary executable gives high risk",
        result["risk_level"] == "high",
    )

    check(
        "Risk score is numeric",
        isinstance(result["risk_score"], int),
    )

    # Benign service.
    benign = root / "normal.service"
    benign.write_text(
        "[Unit]\n"
        "Description=Normal Test Service\n"
        "[Service]\n"
        "ExecStart=/usr/bin/python3 /opt/example/app.py\n"
        "User=appuser\n"
        "Group=appgroup\n",
        encoding="utf-8",
    )
    benign.chmod(0o644)

    benign_result = analyzer.analyze(benign)

    check(
        "Normal service analyzed",
        benign_result["analysis_status"] == "analyzed",
    )

    check(
        "Normal executable not flagged as temporary",
        "execstart_uses_temporary_location"
        not in benign_result["indicators"],
    )

    check(
        "Normal service has low risk",
        benign_result["risk_level"] == "low",
    )

    # Shell command string.
    shell_service = root / "shell.service"
    shell_service.write_text(
        "[Service]\n"
        "ExecStart=/bin/sh -c 'echo hello'\n",
        encoding="utf-8",
    )
    shell_service.chmod(0o644)

    shell_result = analyzer.analyze(shell_service)

    check(
        "Shell executable detected",
        "execstart_uses_shell" in shell_result["indicators"],
    )

    check(
        "Shell command string detected",
        "shell_execstart_uses_command_string"
        in shell_result["indicators"],
    )

    check(
        "Shell command string receives medium risk",
        shell_result["risk_level"] == "medium",
    )

    check(
        "Shell indicator contributes to risk score",
        shell_result["risk_score"] >= 2,
    )

    # A tool name in an ordinary argument must not imply tool execution.
    argument_service = root / "argument_tool.service"
    argument_service.write_text(
        "[Service]\n"
        "ExecStart=/usr/bin/python3 /opt/curl\n",
        encoding="utf-8",
    )
    argument_service.chmod(0o644)

    argument_result = analyzer.analyze(argument_service)

    check(
        "Tool name in argument is not treated as executable",
        "execstart_contains_network_or_encoding_tool"
        not in argument_result["indicators"],
    )

    # A systemd executable prefix must not break executable detection.
    prefix_service = root / "prefix.service"
    prefix_service.write_text(
        "[Service]\n"
        "ExecStart=-/tmp/prefixed-agent\n",
        encoding="utf-8",
    )
    prefix_service.chmod(0o644)

    prefix_result = analyzer.analyze(prefix_service)

    check(
        "Systemd executable prefix handled",
        "execstart_uses_temporary_location"
        in prefix_result["indicators"],
    )

    # A shell without -c should still be identified without
    # being classified as a command-string invocation.
    shell_without_c = root / "shell_without_c.service"
    shell_without_c.write_text(
        "[Service]\n"
        "ExecStart=/bin/bash /opt/worker.sh\n",
        encoding="utf-8",
    )
    shell_without_c.chmod(0o644)

    shell_without_c_result = analyzer.analyze(shell_without_c)

    check(
        "Shell without command string detected",
        "execstart_uses_shell"
        in shell_without_c_result["indicators"]
        and "shell_execstart_uses_command_string"
        not in shell_without_c_result["indicators"],
    )

    # Network/encoding tool reference.
    tool_service = root / "tool.service"
    tool_service.write_text(
        "[Service]\n"
        "ExecStart=/usr/bin/curl https://example.invalid/payload\n",
        encoding="utf-8",
    )

    tool_result = analyzer.analyze(tool_service)

    check(
        "Network tool reference detected",
        "execstart_contains_network_or_encoding_tool"
        in tool_result["indicators"],
    )

    # World-writable service file.
    writable_service = root / "writable.service"
    writable_service.write_text(
        "[Service]\n"
        "ExecStart=/usr/bin/python3 /opt/app.py\n",
        encoding="utf-8",
    )
    writable_service.chmod(0o666)

    writable_result = analyzer.analyze(writable_service)

    check(
        "World-writable file detected",
        "service_file_is_world_writable"
        in writable_result["indicators"],
    )

    check(
        "World-writable file receives high risk",
        writable_result["risk_level"] == "high",
    )

    # Missing ExecStart.
    missing_exec = root / "missing_exec.service"
    missing_exec.write_text(
        "[Service]\n"
        "User=appuser\n",
        encoding="utf-8",
    )

    missing_exec_result = analyzer.analyze(missing_exec)

    check(
        "Missing ExecStart detected",
        "service_execstart_missing"
        in missing_exec_result["indicators"],
    )

    # Symbolic link must be rejected without following its target.
    symlink_target = root / "symlink_target.service"
    symlink_target.write_text(
        "[Service]\n"
        "ExecStart=/tmp/should-not-be-analyzed\n",
        encoding="utf-8",
    )

    symlink_service = root / "symlink.service"
    symlink_service.symlink_to(symlink_target)

    symlink_result = analyzer.analyze(symlink_service)

    check(
        "Symbolic link service rejected",
        symlink_result["analysis_status"] == "rejected",
    )

    check(
        "Symbolic link indicator recorded",
        "service_file_is_symlink" in symlink_result["indicators"],
    )

    check(
        "Symbolic link target not analyzed",
        symlink_result["service"] == {},
    )

    # FIFO files must be rejected without blocking the analyzer.
    fifo_service = root / "fifo.service"
    fifo_service_created = False

    try:
        import os
        os.mkfifo(fifo_service)
        fifo_service_created = True
    except (AttributeError, NotImplementedError, OSError):
        pass

    if fifo_service_created:
        fifo_result = analyzer.analyze(fifo_service)

        check(
            "FIFO service rejected without blocking",
            fifo_result["analysis_status"] == "rejected"
            and "regular file" in " ".join(fifo_result["evidence"]).lower(),
        )
    else:
        print("FIFO service test SKIPPED: FIFO creation unavailable")

    # Character devices must be rejected before opening for reading.
    device_service = root / "device.service"
    device_service_created = False

    if hasattr(os, "mknod") and hasattr(os, "makedev"):
        try:
            os.mknod(
                device_service,
                stat.S_IFCHR | 0o600,
                os.makedev(1, 3),
            )
            device_service_created = True
        except (OSError, NotImplementedError):
            pass

    if device_service_created:
        device_result = analyzer.analyze(device_service)

        check(
            "Character device service rejected",
            device_result["analysis_status"] == "rejected"
            and "regular file" in " ".join(
                device_result["evidence"]
            ).lower(),
        )
    else:
        print(
            "Character device test SKIPPED: "
            "device creation unavailable or not permitted"
        )

    # Parent directory symlinks must also be rejected.
    real_parent = root / "real_parent"
    real_parent.mkdir()

    parent_target = real_parent / "parent_demo.service"
    parent_target.write_text(
        "[Service]\nExecStart=/usr/bin/python3\n",
        encoding="utf-8",
    )

    parent_symlink = root / "parent_symlink"
    parent_symlink.symlink_to(real_parent, target_is_directory=True)

    parent_result = analyzer.analyze(
        parent_symlink / "parent_demo.service"
    )

    check(
        "Parent directory symlink rejected",
        parent_result["analysis_status"] == "rejected",
    )

    check(
        "Parent symlink indicator recorded",
        "service_path_parent_component_rejected"
        in parent_result["indicators"],
    )

    check(
        "Parent symlink target not analyzed",
        parent_result["service"] == {},
    )

    # Maximum service file size: exactly 1 MiB should be accepted.
    max_size = 1024 * 1024

    exact_limit = root / "exact_limit.service"
    prefix = (
        "[Service]\n"
        "ExecStart=/usr/bin/python3\n"
    )
    padding = "#" + ("x" * (max_size - len(prefix) - 1))
    exact_limit.write_text(prefix + padding, encoding="utf-8")
    exact_limit.chmod(0o644)

    exact_limit_result = analyzer.analyze(exact_limit)

    check(
        "File at maximum size is analyzed",
        exact_limit.stat().st_size == max_size
        and exact_limit_result["analysis_status"] == "analyzed",
    )

    # Files larger than 1 MiB must be rejected before reading.
    oversized = root / "oversized.service"
    oversized.write_bytes(b"[Service]\n" + b"#" * max_size)

    oversized_result = analyzer.analyze(oversized)

    check(
        "Oversized service file rejected",
        oversized.stat().st_size > max_size
        and oversized_result["analysis_status"] == "rejected",
    )

    check(
        "Oversized file rejection reason recorded",
        any(
            "exceeds maximum analysis size" in item
            for item in oversized_result["evidence"]
        ),
    )

    # ExecStart continuation lines must be joined with one space.
    continuation = root / "continuation.service"
    continuation.write_text(
        "[Unit]\n"
        "Description=Continuation Test\n"
        "[Service]\n"
        "ExecStart=/usr/bin/python3 " + chr(92) + "\n"
        "    --version\n",
        encoding="utf-8",
    )

    continuation_result = analyzer.analyze(continuation)

    check(
        "Continuation service analyzed",
        continuation_result["analysis_status"] == "analyzed",
    )

    check(
        "ExecStart continuation joined correctly",
        continuation_result["service"].get("ExecStart")
        == ["/usr/bin/python3 --version"],
    )

    # Invalid UTF-8 bytes must be handled without crashing.
    malformed = root / "malformed.service"
    malformed.write_bytes(
        b"[Service]\n"
        b"ExecStart=/usr/bin/python3\n"
        b"Description=Invalid UTF-8: \xff\xfe\xfa\n"
    )
    malformed.chmod(0o644)

    malformed_result = analyzer.analyze(malformed)

    check(
        "Invalid UTF-8 handled safely",
        malformed_result["analysis_status"] == "analyzed",
    )

    check(
        "Valid directives extracted from malformed file",
        malformed_result["service"].get("ExecStart")
        == ["/usr/bin/python3"],
    )

    # A directory with a .service suffix must not be analyzed as a file.
    directory_service = root / "directory.service"
    directory_service.mkdir()

    directory_result = analyzer.analyze(directory_service)

    check(
        "Directory with service suffix rejected safely",
        directory_result["analysis_status"] == "rejected",
    )

    # Invalid file type.
    invalid = analyzer.analyze(root / "not-a-service.txt")

    check(
        "Non-service file rejected",
        invalid["analysis_status"] == "rejected",
    )

    # Missing file.
    missing = analyzer.analyze(root / "missing.service")

    check(
        "Missing service handled safely",
        missing["analysis_status"] == "error",
    )

print("\nSystemd Analyzer Test Summary")
print("-----------------------------")
print("All tests passed.")
