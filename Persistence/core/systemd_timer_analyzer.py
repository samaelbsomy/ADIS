import errno
import os
import re
import stat

from pathlib import Path


MAX_TIMER_FILE_SIZE = 1024 * 1024

SUSPICIOUS_EXEC_DIRS = {
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/run/user",
}


class SystemdTimerAnalyzer:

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


    def _extract_timer_data(self, content):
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

        sections = {
            "Unit": {},
            "Timer": {},
        }

        section = None

        for line in logical_lines:
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue

            if section not in sections or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()

            if not key:
                continue

            sections[section].setdefault(key, []).append(value)

        return sections


    def _analyze_timer_data(self, timer_data, result):
        interval_keys = {
            "OnActiveSec",
            "OnBootSec",
            "OnStartupSec",
            "OnUnitActiveSec",
            "OnUnitInactiveSec",
        }

        for key in interval_keys:
            for value in timer_data.get(key, []):
                match = re.fullmatch(
                    r"\s*(\d+(?:\.\d+)?)\s*(ms|s|min|m|h|d|w)\s*",
                    value,
                    re.IGNORECASE,
                )

                if not match:
                    continue

                amount = float(match.group(1))
                unit = match.group(2).lower()

                multipliers = {
                    "ms": 0.001,
                    "s": 1,
                    "min": 60,
                    "m": 60,
                    "h": 3600,
                    "d": 86400,
                    "w": 604800,
                }

                seconds = amount * multipliers[unit]

                if 0 < seconds < 60:
                    self._add_indicator(
                        result,
                        "very_short_timer_interval",
                        f"{key} uses a very short interval: {value}",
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
                "O_PATH is required for safe timer file inspection",
            )

        absolute_path = os.path.abspath(os.fspath(path))
        components = Path(absolute_path).parts

        if len(components) < 2:
            raise ValueError("Invalid timer file path")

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

    def analyze(self, timer_path):
        path = Path(timer_path)

        result = {
            "analyzer": "systemd_timer",
            "path": str(path),
            "analysis_status": "unknown",
            "risk_score": 0,
            "risk_level": "unknown",
            "timer": {},
            "metadata": {},
            "indicators": [],
            "evidence": [],
        }

        if path.suffix != ".timer":
            result["analysis_status"] = "rejected"
            result["evidence"].append(
                "File is not a systemd timer unit"
            )
            return result

        try:
            fd = self._open_path_without_symlinks(path)

            try:
                file_stat = os.fstat(fd)

                if stat.S_ISLNK(file_stat.st_mode):
                    self._add_indicator(
                        result,
                        "timer_file_is_symlink",
                        "Timer file is a symbolic link",
                        2,
                    )
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Symbolic link timer files are not followed"
                    )
                    return result

                if not stat.S_ISREG(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Timer path does not reference a regular file"
                    )
                    return result

                if file_stat.st_size > MAX_TIMER_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Timer file exceeds maximum analysis size"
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
                        "timer_file_is_group_writable",
                        "Timer file is writable by its group",
                        2,
                    )

                if mode & stat.S_IWOTH:
                    self._add_indicator(
                        result,
                        "timer_file_is_world_writable",
                        "Timer file is writable by everyone",
                        4,
                    )

                read_fd = os.open(
                    f"/proc/self/fd/{fd}",
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
                )

                try:
                    chunks = []
                    remaining = MAX_TIMER_FILE_SIZE + 1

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

                if len(raw_content) > MAX_TIMER_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Timer file exceeds maximum analysis size"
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
                    "timer_file_is_symlink",
                    "Timer file is a symbolic link",
                    2,
                )
                result["analysis_status"] = "rejected"
                result["evidence"].append(
                    "Symbolic link timer files are not followed"
                )
                return result

            if error.errno == errno.ENOTDIR:
                self._add_indicator(
                    result,
                    "timer_path_parent_component_rejected",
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

        timer_data = self._extract_timer_data(content)
        result["timer"] = timer_data

        self._analyze_timer_data(
            timer_data.get("Timer", {}),
            result,
        )

        self._calculate_risk(result)

        result["analysis_status"] = "analyzed"

        if not result["evidence"]:
            result["evidence"].append(
                "No suspicious timer configuration detected"
            )

        return result
