import errno
import os
import shlex
import stat

from pathlib import Path


MAX_STARTUP_FILE_SIZE = 1024 * 1024

SUSPICIOUS_EXEC_DIRS = {
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/run/user",
}

NETWORK_TOOLS = {"curl", "wget"}
SHELL_NAMES = {"sh", "bash", "dash", "zsh"}
COMMAND_SEPARATORS = {";", "&&", "||", "&", "|"}


class ShellStartupAnalyzer:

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
                "O_PATH is required for safe startup file inspection",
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
            remaining = MAX_STARTUP_FILE_SIZE + 1

            while remaining > 0:
                chunk = os.read(read_fd, min(65536, remaining))

                if not chunk:
                    break

                chunks.append(chunk)
                remaining -= len(chunk)

            return b"".join(chunks)

        finally:
            os.close(read_fd)

    def _command_name(self, token):
        return Path(token).name.lower()

    def _analyze_line(self, line, line_number, result):
        lexer = shlex.shlex(
            line,
            posix=True,
            punctuation_chars="|;&",
        )
        lexer.whitespace_split = True
        lexer.commenters = "#"

        try:
            tokens = list(lexer)
        except ValueError:
            self._add_indicator(
                result,
                "startup_line_parse_error",
                f"Could not safely parse startup line {line_number}",
                1,
            )
            return

        if not tokens:
            return

        command_positions = [0]

        for index, token in enumerate(tokens[:-1]):
            if token in COMMAND_SEPARATORS:
                command_positions.append(index + 1)

        def command_at(position):
            command_index = position

            while (
                command_index < len(tokens)
                and "=" in tokens[command_index]
                and not tokens[command_index].startswith("=")
                and tokens[command_index].split("=", 1)[0].replace("_", "a").isalnum()
            ):
                command_index += 1

            if command_index >= len(tokens):
                return None

            executable = tokens[command_index]

            if executable in {"command", "exec"}:
                command_index += 1

                if command_index >= len(tokens):
                    return None

                executable = tokens[command_index]

            return (
                command_index,
                self._command_name(executable),
                executable,
            )

        def segment_end(position):
            for index in range(position, len(tokens)):
                if tokens[index] in COMMAND_SEPARATORS:
                    return index
            return len(tokens)

        # Inspect actual command positions, not arbitrary arguments.
        for position in command_positions:
            command = command_at(position)

            if command is None:
                continue

            command_index, command_name, executable = command
            end_index = segment_end(position)
            arguments = tokens[command_index + 1:end_index]

            if (
                executable.startswith("/")
                and self._is_temporary_path(executable)
            ):
                self._add_indicator(
                    result,
                    "startup_exec_uses_temporary_location",
                    f"Startup command executes a file from a temporary location on line {line_number}: {executable}",
                    4,
                )

            if command_name == "eval" and any(
                "$(" in item or "`" in item or "${" in item
                for item in arguments
            ):
                self._add_indicator(
                    result,
                    "startup_eval_dynamic_content",
                    f"Dynamic content is passed to eval on line {line_number}",
                    3,
                )

        # Inspect complete pipelines from their first to last command.
        for index, token in enumerate(tokens):
            if token != "|":
                continue

            pipeline_start = 0

            for previous in range(index - 1, -1, -1):
                if tokens[previous] in COMMAND_SEPARATORS:
                    if tokens[previous] == "|":
                        continue

                    pipeline_start = previous + 1
                    break

            pipeline_end = len(tokens)
            last_pipe = index

            for following in range(index + 1, len(tokens)):
                if tokens[following] in COMMAND_SEPARATORS:
                    if tokens[following] == "|":
                        last_pipe = following
                        continue

                    pipeline_end = following
                    break

            right_start = last_pipe + 1

            first_pipe = next(
                (
                    position
                    for position in range(pipeline_start, pipeline_end)
                    if tokens[position] == "|"
                ),
                index,
            )

            first_command = command_at(pipeline_start)
            last_command = command_at(right_start)

            if first_command is None or last_command is None:
                continue

            first_index, first_name, _ = first_command
            _, last_name, _ = last_command

            first_arguments = tokens[first_index + 1:first_pipe]

            if (
                first_name in NETWORK_TOOLS
                and last_name in SHELL_NAMES
            ):
                self._add_indicator(
                    result,
                    "startup_download_piped_to_shell",
                    f"Network download output is piped to a shell on line {line_number}",
                    4,
                )

            if (
                first_name == "base64"
                and last_name in SHELL_NAMES
                and any(
                    item in {"-d", "--decode"}
                    for item in first_arguments
                )
            ):
                self._add_indicator(
                    result,
                    "startup_decoded_content_piped_to_shell",
                    f"Decoded content is piped to a shell on line {line_number}",
                    3,
                )

    def analyze(self, startup_path):
        path = Path(startup_path)

        result = {
            "analyzer": "shell_startup",
            "path": str(path),
            "analysis_status": "unknown",
            "risk_score": 0,
            "risk_level": "unknown",
            "metadata": {},
            "lines_analyzed": 0,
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
                        "Symbolic link startup files are not followed"
                    )
                    return result

                if not stat.S_ISREG(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Startup path does not reference a regular file"
                    )
                    return result

                if file_stat.st_size > MAX_STARTUP_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Startup file exceeds maximum analysis size"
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
                        "startup_file_is_group_writable",
                        "Startup file is writable by its group",
                        2,
                    )

                if mode & stat.S_IWOTH:
                    self._add_indicator(
                        result,
                        "startup_file_is_world_writable",
                        "Startup file is writable by everyone",
                        4,
                    )

                raw_content = self._read_file(fd)

                if len(raw_content) > MAX_STARTUP_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "Startup file exceeds maximum analysis size"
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
                result["analysis_status"] = "rejected"
                result["indicators"].append("startup_file_is_symlink")
                result["evidence"].append(
                    "Symbolic links are not followed"
                )
                return result

            if error.errno == errno.ENOTDIR:
                result["analysis_status"] = "rejected"
                result["indicators"].append(
                    "startup_path_parent_component_rejected"
                )
                result["evidence"].append(
                    "A parent component is a symbolic link or is not a directory"
                )
                return result

            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        except ValueError as error:
            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        lines = content.splitlines()

        for line_number, line in enumerate(lines, start=1):
            self._analyze_line(line, line_number, result)

        result["lines_analyzed"] = len(lines)
        result["analysis_status"] = "analyzed"

        self._calculate_risk(result)

        if not result["evidence"]:
            result["evidence"].append(
                "Startup file analyzed; no suspicious command patterns detected"
            )

        return result
