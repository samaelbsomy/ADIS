import errno
import os
import shlex
import stat

from pathlib import Path


SUSPICIOUS_EXEC_DIRS = {
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/run/user",
}

SUSPICIOUS_TOOLS = {
    "curl",
    "wget",
    "nc",
    "netcat",
    "ncat",
    "socat",
    "base64",
}

MAX_SERVICE_FILE_SIZE = 1024 * 1024


class SystemdAnalyzer:

    def _add_indicator(self, result, indicator, evidence, score):
        if indicator not in result["indicators"]:
            result["indicators"].append(indicator)
            result["risk_score"] += score

        if evidence not in result["evidence"]:
            result["evidence"].append(evidence)

    def _is_temporary_path(self, value):
        candidate = Path(os.path.normpath(os.fspath(value)))

        return any(
            candidate == Path(directory)
            or Path(directory) in candidate.parents
            for directory in SUSPICIOUS_EXEC_DIRS
        )

    def _extract_service_data(self, content):
        logical_lines = []
        pending = ""

        for line in content.splitlines():
            stripped = line.strip()

            if not stripped or stripped.startswith(("#", ";")):
                continue

            if stripped.endswith("\\"):
                pending += stripped[:-1].strip() + " "
                continue

            logical_lines.append((pending + stripped).strip())
            pending = ""

        if pending:
            logical_lines.append(pending)

        section = None
        service_data = {}

        for line in logical_lines:
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue

            if section != "Service" or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()

            if key not in {
                "ExecStart",
                "User",
                "Group",
                "WorkingDirectory",
            }:
                continue

            if key == "ExecStart":
                service_data.setdefault(key, []).append(value)
            else:
                service_data[key] = value

        return service_data

    def _analyze_execstart(self, command, result):
        try:
            tokens = shlex.split(command)
        except ValueError:
            self._add_indicator(
                result,
                "execstart_parse_error",
                "Could not parse ExecStart command safely",
                2,
            )
            return

        if not tokens:
            return

        executable = tokens[0]

        # Handle common systemd executable prefixes.
        while executable and executable[0] in "-@:+!":
            executable = executable[1:]

        if not executable.startswith("/"):
            self._add_indicator(
                result,
                "execstart_not_absolute",
                "ExecStart executable is not an absolute path",
                2,
            )
            return

        executable_path = Path(executable)

        result["evidence"].append(
            f"ExecStart executable: {executable}"
        )

        if self._is_temporary_path(str(executable_path)):
            self._add_indicator(
                result,
                "execstart_uses_temporary_location",
                f"ExecStart uses temporary location: {executable}",
                4,
            )

        shell_paths = {
            "/bin/sh",
            "/bin/bash",
            "/usr/bin/sh",
            "/usr/bin/bash",
        }

        if executable in shell_paths:
            result["indicators"].append("execstart_uses_shell")
            result["evidence"].append(
                "ExecStart launches a shell; inspect its arguments"
            )

            if "-c" in tokens[1:]:
                self._add_indicator(
                    result,
                    "shell_execstart_uses_command_string",
                    "Shell is invoked with -c to execute a command string",
                    2,
                )

        # Inspect only the executable, not ordinary arguments.
        tool_name = Path(executable).name.lower()

        if tool_name in SUSPICIOUS_TOOLS:
            self._add_indicator(
                result,
                "execstart_contains_network_or_encoding_tool",
                f"ExecStart executable is a network or encoding tool: {tool_name}",
                2,
            )

    def _calculate_risk(self, result):
        score = result["risk_score"]

        if score >= 4:
            level = "high"
        elif score >= 2:
            level = "medium"
        else:
            level = "low"

        result["risk_level"] = level

    def _open_path_without_symlinks(self, path):
        if not hasattr(os, "O_PATH"):
            raise OSError(
                errno.ENOTSUP,
                "O_PATH is required for safe service file inspection",
            )

        absolute_path = os.path.abspath(os.fspath(path))
        components = Path(absolute_path).parts

        directory_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )

        file_flags = (
            os.O_PATH
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )

        directory_fd = os.open(os.path.sep, directory_flags)

        try:
            for component in components[1:-1]:
                next_fd = os.open(
                    component,
                    directory_flags,
                    dir_fd=directory_fd,
                )
                os.close(directory_fd)
                directory_fd = next_fd

            return os.open(
                components[-1],
                file_flags,
                dir_fd=directory_fd,
            )
        finally:
            os.close(directory_fd)

    def analyze(self, service_path):

        path = Path(service_path)

        result = {
            "analyzer": "systemd",
            "path": str(path),
            "analysis_status": "unknown",
            "risk_score": 0,
            "risk_level": "unknown",
            "service": {},
            "metadata": {},
            "indicators": [],
            "evidence": [],
        }

        if path.suffix != ".service":
            result["analysis_status"] = "rejected"
            result["evidence"].append(
                "File is not a systemd service unit"
            )
            return result

        try:
            fd = self._open_path_without_symlinks(path)

            try:
                file_stat = os.fstat(fd)

                if stat.S_ISLNK(file_stat.st_mode):
                    self._add_indicator(
                        result,
                        "service_file_is_symlink",
                        "Service file is a symbolic link",
                        2,
                    )
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Symbolic link service files are not followed"
                    )
                    return result

                if not stat.S_ISREG(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Service path does not reference a regular file"
                    )
                    return result

                if file_stat.st_size > MAX_SERVICE_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Service file exceeds maximum analysis size"
                    )
                    return result

                mode = stat.S_IMODE(file_stat.st_mode)

                result["metadata"] = {
                    "owner_uid": file_stat.st_uid,
                    "owner_gid": file_stat.st_gid,
                    "mode": oct(mode),
                    "size": file_stat.st_size,
                    "group_writable": bool(mode & stat.S_IWGRP),
                    "world_writable": bool(mode & stat.S_IWOTH),
                }

                if mode & stat.S_IWGRP:
                    self._add_indicator(
                        result,
                        "service_file_is_group_writable",
                        "Service file is writable by its group",
                        2,
                    )

                if mode & stat.S_IWOTH:
                    self._add_indicator(
                        result,
                        "service_file_is_world_writable",
                        "Service file is writable by everyone",
                        4,
                    )

                read_fd = os.open(
                    f"/proc/self/fd/{fd}",
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
                )

                try:
                    chunks = []
                    remaining = MAX_SERVICE_FILE_SIZE + 1

                    while remaining > 0:
                        chunk = os.read(
                            read_fd,
                            min(65536, remaining),
                        )
                        if not chunk:
                            break

                        chunks.append(chunk)
                        remaining -= len(chunk)

                    raw_content = b"".join(chunks)

                finally:
                    os.close(read_fd)

                if len(raw_content) > MAX_SERVICE_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Service file exceeds maximum analysis size"
                    )
                    return result

                content = raw_content.decode(
                    "utf-8",
                    errors="replace",
                )

            finally:
                os.close(fd)

        except OSError as error:
            if error.errno == errno.ELOOP:
                self._add_indicator(
                    result,
                    "service_file_is_symlink",
                    "Service file is a symbolic link",
                    2,
                )
                result["analysis_status"] = "rejected"
                result["evidence"].append(
                    "Symbolic link service files are not followed"
                )
                return result

            if error.errno == errno.ENOTDIR:
                self._add_indicator(
                    result,
                    "service_path_parent_component_rejected",
                    "A parent path component is a symlink or is not a directory",
                    2,
                )
                result["analysis_status"] = "rejected"
                result["evidence"].append(
                    "Symbolic links and invalid parent components are not followed"
                )
                return result

            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        except ValueError as error:
            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        service_data = self._extract_service_data(content)
        result["service"] = service_data

        if not service_data.get("ExecStart"):
            self._add_indicator(
                result,
                "service_execstart_missing",
                "No ExecStart directive found in Service section",
                2,
            )

        for command in service_data.get("ExecStart", []):
            self._analyze_execstart(command, result)

        if "User" not in service_data:
            result["evidence"].append(
                "User directive is not explicitly set"
            )

        working_directory = service_data.get("WorkingDirectory")

        if working_directory:
            result["evidence"].append(
                f"WorkingDirectory: {working_directory}"
            )

            if self._is_temporary_path(working_directory):
                self._add_indicator(
                    result,
                    "working_directory_is_temporary",
                    "WorkingDirectory points to a temporary location",
                    2,
                )

        result["analysis_status"] = "analyzed"
        self._calculate_risk(result)

        if not result["evidence"]:
            result["evidence"].append(
                "Service file analyzed; no additional evidence collected"
            )

        return result
