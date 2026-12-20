import errno
import os
import shlex
import stat

from pathlib import Path


MAX_CRON_FILE_SIZE = 1024 * 1024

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

CRON_SPECIAL_TIMES = {
    "@reboot",
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
}

ENV_ASSIGNMENTS = {
    "PATH",
    "SHELL",
    "HOME",
    "MAILTO",
    "CRON_TZ",
}


class CronAnalyzer:

    def _add_indicator(self, result, indicator, evidence, score):
        if indicator not in result["indicators"]:
            result["indicators"].append(indicator)
            result["risk_score"] += score

        if evidence not in result["evidence"]:
            result["evidence"].append(evidence)

    def _calculate_risk(self, result):
        score = result["risk_score"]

        if score >= 4:
            result["risk_level"] = "high"
        elif score >= 2:
            result["risk_level"] = "medium"
        else:
            result["risk_level"] = "low"

    def _is_temporary_path(self, value):
        candidate = Path(os.path.normpath(os.fspath(value)))

        return any(
            candidate == Path(directory)
            or Path(directory) in candidate.parents
            for directory in SUSPICIOUS_EXEC_DIRS
        )

    def _open_path_without_symlinks(self, path):
        if not hasattr(os, "O_PATH"):
            raise OSError(
                errno.ENOTSUP,
                "O_PATH is required for safe Cron file inspection",
            )

        absolute_path = os.path.abspath(os.fspath(path))
        components = Path(absolute_path).parts

        if len(components) < 2:
            raise OSError(errno.EINVAL, "Invalid file path")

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

    def _read_file(self, fd):
        read_fd = os.open(
            f"/proc/self/fd/{fd}",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )

        try:
            chunks = []
            remaining = MAX_CRON_FILE_SIZE + 1

            while remaining > 0:
                chunk = os.read(read_fd, min(65536, remaining))

                if not chunk:
                    break

                chunks.append(chunk)
                remaining -= len(chunk)

            return b"".join(chunks)
        finally:
            os.close(read_fd)

    def _extract_command(self, line, system_cron=False):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            return None, None

        try:
            tokens = shlex.split(stripped)
        except ValueError:
            return None, "Cron line could not be parsed safely"

        if not tokens:
            return None, None

        first = tokens[0]

        if "=" in first and first.split("=", 1)[0] in ENV_ASSIGNMENTS:
            return None, None

        if first.startswith("@"):
            if first not in CRON_SPECIAL_TIMES:
                return None, "Unknown special Cron schedule"

            # System cron files include a username after the schedule.
            command_index = 2 if system_cron else 1

            if len(tokens) <= command_index:
                return None, "Cron special schedule has no command"

            return " ".join(tokens[command_index:]), first

        # Standard user crontab:
        # minute hour day month weekday command
        #
        # /etc/cron.d format:
        # minute hour day month weekday user command
        command_index = 6 if system_cron else 5

        if len(tokens) <= command_index:
            return None, "Cron entry has insufficient fields"

        return " ".join(tokens[command_index:]), None

    def _analyze_command(self, command, result):
        try:
            tokens = shlex.split(command)
        except ValueError:
            self._add_indicator(
                result,
                "cron_command_parse_error",
                "Could not safely parse a scheduled command",
                2,
            )
            return

        if not tokens:
            return

        executable = tokens[0]

        # Inspect the executable only, not ordinary arguments.
        executable_name = Path(executable).name.lower()

        if executable.startswith("/") and self._is_temporary_path(executable):
            self._add_indicator(
                result,
                "cron_uses_temporary_executable",
                f"Cron command uses a temporary executable: {executable}",
                4,
            )

        if executable_name in SUSPICIOUS_TOOLS:
            self._add_indicator(
                result,
                "cron_uses_network_or_encoding_tool",
                f"Cron command launches a network or encoding tool: {executable_name}",
                2,
            )

        if executable in {
            "/bin/sh",
            "/bin/bash",
            "/usr/bin/sh",
            "/usr/bin/bash",
        } and "-c" in tokens[1:]:
            self._add_indicator(
                result,
                "cron_shell_command_string",
                "Cron launches a shell with a command string",
                2,
            )

    def analyze(self, cron_path):
        path = Path(cron_path)

        result = {
            "analyzer": "cron",
            "path": str(path),
            "analysis_status": "unknown",
            "risk_score": 0,
            "risk_level": "unknown",
            "metadata": {},
            "entries_analyzed": 0,
            "indicators": [],
            "evidence": [],
        }

        try:
            fd = self._open_path_without_symlinks(path)

            try:
                file_stat = os.fstat(fd)

                if stat.S_ISLNK(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Symbolic link Cron files are not followed"
                    )
                    return result

                if not stat.S_ISREG(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Cron path does not reference a regular file"
                    )
                    return result

                if file_stat.st_size > MAX_CRON_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Cron file exceeds maximum analysis size"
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
                        "cron_file_is_group_writable",
                        "Cron file is writable by its group",
                        2,
                    )

                if mode & stat.S_IWOTH:
                    self._add_indicator(
                        result,
                        "cron_file_is_world_writable",
                        "Cron file is writable by everyone",
                        4,
                    )

                raw_content = self._read_file(fd)

                if len(raw_content) > MAX_CRON_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Cron file exceeds maximum analysis size"
                    )
                    return result

                content = raw_content.decode(
                    "utf-8",
                    errors="replace",
                )

            finally:
                os.close(fd)

        except OSError as error:
            if error.errno in {errno.ELOOP, errno.ENOTDIR}:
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

        path_parts = {part.lower() for part in path.parts}

        system_cron = (
            "cron.d" in path_parts
            or path.name.lower() == "crontab"
        )

        script_mode = bool(
            path_parts.intersection({
                "cron.hourly",
                "cron.daily",
                "cron.weekly",
                "cron.monthly",
            })
        )

        for line_number, line in enumerate(content.splitlines(), 1):

            if script_mode:
                stripped = line.strip()

                if not stripped or stripped.startswith("#"):
                    continue

                # Cron periodic directories contain executable scripts,
                # not crontab schedule entries. Inspect text only.
                command = stripped
                schedule = None

            else:
                command, schedule = self._extract_command(
                    line,
                    system_cron=system_cron,
                )

            if schedule and schedule.startswith("@"):
                if schedule == "@reboot":
                    self._add_indicator(
                        result,
                        "cron_reboot_schedule",
                        f"Line {line_number} uses @reboot",
                        1,
                    )

                elif schedule is None:
                    pass

            if command is None:
                if line.strip() and not line.lstrip().startswith("#"):
                    if "=" not in line.split()[0]:
                        self._add_indicator(
                            result,
                            "cron_malformed_entry",
                            f"Line {line_number} is not a valid Cron entry",
                            1,
                        )
                continue

            result["entries_analyzed"] += 1
            self._analyze_command(command, result)

        result["analysis_status"] = "analyzed"
        self._calculate_risk(result)

        if not result["evidence"]:
            result["evidence"].append(
                "Cron file analyzed; no suspicious indicators found"
            )

        return result
