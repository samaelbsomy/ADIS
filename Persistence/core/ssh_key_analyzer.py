import base64
import binascii
import errno
import os
import stat
import struct

from pathlib import Path


MAX_SSH_FILE_SIZE = 1024 * 1024
MAX_SSH_LINE_SIZE = 16384

SUPPORTED_KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}

KNOWN_OPTIONS = {
    "cert-authority",
    "command",
    "environment",
    "expiry-time",
    "from",
    "no-agent-forwarding",
    "no-port-forwarding",
    "no-pty",
    "no-user-rc",
    "no-X11-forwarding",
    "permitopen",
    "permitlisten",
    "principals",
    "restrict",
    "tunnel",
    "verify-required",
}


class SSHKeyAnalyzer:

    def _add_indicator(self, result, indicator, evidence, score):
        if indicator not in result["indicators"]:
            result["indicators"].append(indicator)
            result["risk_score"] += score

        if evidence not in result["evidence"]:
            result["evidence"].append(evidence)

    def _read_string(self, data, offset):
        if offset + 4 > len(data):
            raise ValueError("Truncated SSH key field length")

        length = struct.unpack(
            ">I",
            data[offset:offset + 4],
        )[0]

        offset += 4
        end = offset + length

        if end > len(data):
            raise ValueError("Truncated SSH key field")

        return data[offset:end], end

    def _validate_key_blob(self, key_type, encoded):
        try:
            blob = base64.b64decode(
                encoded.encode("ascii"),
                validate=True,
            )
        except (ValueError, UnicodeEncodeError, binascii.Error):
            return False, "Invalid Base64 key data"

        if not blob or len(blob) > MAX_SSH_LINE_SIZE:
            return False, "SSH key data is empty or oversized"

        try:
            embedded_type, offset = self._read_string(blob, 0)
            embedded_type = embedded_type.decode("ascii")

            if embedded_type != key_type:
                return False, "Declared and embedded SSH key types differ"

            if key_type == "ssh-ed25519":
                public_key, offset = self._read_string(blob, offset)

                if len(public_key) != 32:
                    return False, "Invalid Ed25519 public key length"

            elif key_type == "ssh-rsa":
                exponent, offset = self._read_string(blob, offset)
                modulus, offset = self._read_string(blob, offset)

                if not exponent or not modulus:
                    return False, "Invalid RSA public key parameters"

            elif key_type.startswith("ecdsa-sha2-"):
                curve, offset = self._read_string(blob, offset)
                point, offset = self._read_string(blob, offset)

                expected_curve = key_type.removeprefix(
                    "ecdsa-sha2-"
                ).encode("ascii")

                if curve != expected_curve:
                    return False, "ECDSA curve does not match key type"

                if not point:
                    return False, "ECDSA public point is empty"

            elif key_type == "sk-ssh-ed25519@openssh.com":
                public_key, offset = self._read_string(blob, offset)
                application, offset = self._read_string(blob, offset)

                if len(public_key) != 32 or not application:
                    return False, "Invalid security-key Ed25519 fields"

            elif key_type == "sk-ecdsa-sha2-nistp256@openssh.com":
                curve, offset = self._read_string(blob, offset)
                point, offset = self._read_string(blob, offset)
                application, offset = self._read_string(blob, offset)

                if (
                    curve != b"nistp256"
                    or not point
                    or not application
                ):
                    return False, "Invalid security-key ECDSA fields"

            if offset != len(blob):
                return False, "Unexpected trailing SSH key data"

        except (ValueError, UnicodeDecodeError, struct.error):
            return False, "Malformed SSH public key structure"

        return True, None

    def _parse_options(self, value, result):
        if not value:
            return

        options = []
        current = []
        in_quotes = False
        escaped = False

        for char in value:
            if escaped:
                current.append(char)
                escaped = False
                continue

            if char == "\\\\" and in_quotes:
                current.append(char)
                escaped = True
                continue

            if char == '"':
                current.append(char)
                in_quotes = not in_quotes
                continue

            if char == "," and not in_quotes:
                options.append("".join(current))
                current = []
                continue

            current.append(char)

        options.append("".join(current))

        if in_quotes or escaped:
            self._add_indicator(
                result,
                "ssh_key_malformed_option",
                "SSH key contains an unterminated quoted option",
                1,
            )

        for option in options:
            name = option.split("=", 1)[0].strip()

            if not name:
                self._add_indicator(
                    result,
                    "ssh_key_malformed_option",
                    "SSH key contains an empty option",
                    1,
                )
                continue

            if name not in KNOWN_OPTIONS:
                self._add_indicator(
                    result,
                    "ssh_key_unknown_option",
                    f"SSH key contains an unrecognized option: {name}",
                    1,
                )

    def _parse_line(self, line, result, seen_keys):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            return

        if len(stripped) > MAX_SSH_LINE_SIZE:
            self._add_indicator(
                result,
                "ssh_key_line_oversized",
                "SSH authorized_keys line exceeds maximum length",
                2,
            )
            return

        parts = stripped.split()

        if len(parts) < 2:
            self._add_indicator(
                result,
                "ssh_key_malformed_entry",
                "SSH authorized_keys entry has insufficient fields",
                1,
            )
            return

        key_index = next(
            (
                index
                for index, value in enumerate(parts)
                if value in SUPPORTED_KEY_TYPES
            ),
            None,
        )

        if key_index is None or key_index + 1 >= len(parts):
            self._add_indicator(
                result,
                "ssh_key_unsupported_or_malformed_type",
                "SSH key type is unsupported or malformed",
                1,
            )
            return

        key_type = parts[key_index]
        encoded = parts[key_index + 1]

        valid, error = self._validate_key_blob(
            key_type,
            encoded,
        )

        if not valid:
            self._add_indicator(
                result,
                "ssh_key_invalid_public_key",
                error,
                3,
            )
            return

        fingerprint_data = (key_type, encoded)

        if fingerprint_data in seen_keys:
            self._add_indicator(
                result,
                "ssh_key_duplicate_entry",
                "Duplicate SSH public key entry detected",
                1,
            )
        else:
            seen_keys.add(fingerprint_data)

        if key_index > 0:
            self._parse_options(
                " ".join(parts[:key_index]),
                result,
            )

        result["entries_analyzed"] += 1

        result["evidence"].append(
            f"Valid SSH public key found: {key_type}"
        )

    def _calculate_risk(self, result):
        score = result["risk_score"]

        if score >= 4:
            result["risk_level"] = "high"
        elif score >= 2:
            result["risk_level"] = "medium"
        else:
            result["risk_level"] = "low"

    def _open_path_without_symlinks(self, path):
        if not hasattr(os, "O_PATH"):
            raise OSError(
                errno.ENOTSUP,
                "O_PATH is required for safe SSH key inspection",
            )

        absolute_path = os.path.abspath(os.fspath(path))
        components = Path(absolute_path).parts

        if len(components) < 2:
            raise OSError(errno.EINVAL, "Invalid SSH file path")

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

    def analyze(self, key_path):
        path = Path(key_path)

        result = {
            "analyzer": "ssh_authorized_keys",
            "path": str(path),
            "analysis_status": "unknown",
            "risk_score": 0,
            "risk_level": "unknown",
            "entries_analyzed": 0,
            "metadata": {},
            "indicators": [],
            "evidence": [],
        }

        if path.name not in {"authorized_keys", "authorized_keys2"}:
            result["analysis_status"] = "rejected"
            result["evidence"].append(
                "File is not an SSH authorized_keys file"
            )
            return result

        try:
            fd = self._open_path_without_symlinks(path)

            try:
                file_stat = os.fstat(fd)

                if not stat.S_ISREG(file_stat.st_mode):
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "SSH key path does not reference a regular file"
                    )
                    return result

                if file_stat.st_size > MAX_SSH_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "SSH key file exceeds maximum analysis size"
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
                        "ssh_key_file_is_group_writable",
                        "SSH authorized_keys file is group-writable",
                        2,
                    )

                if mode & stat.S_IWOTH:
                    self._add_indicator(
                        result,
                        "ssh_key_file_is_world_writable",
                        "SSH authorized_keys file is world-writable",
                        4,
                    )

                read_fd = os.open(
                    f"/proc/self/fd/{fd}",
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
                )

                try:
                    chunks = []
                    remaining = MAX_SSH_FILE_SIZE + 1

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

                if len(raw_content) > MAX_SSH_FILE_SIZE:
                    result["analysis_status"] = "rejected"
                    result["evidence"].append(
                        "SSH key file exceeds maximum analysis size"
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
                result["evidence"].append(
                    "Symbolic links are not followed"
                )
                return result

            if error.errno == errno.ENOTDIR:
                result["analysis_status"] = "rejected"
                result["evidence"].append(
                    "A parent path component is a symlink or is not a directory"
                )
                return result

            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        except ValueError as error:
            result["analysis_status"] = "error"
            result["evidence"].append(str(error))
            return result

        seen_keys = set()

        for line in content.splitlines():
            self._parse_line(line, result, seen_keys)

        result["analysis_status"] = "analyzed"
        self._calculate_risk(result)

        if not result["evidence"]:
            result["evidence"].append(
                "SSH authorized_keys file analyzed; no valid keys found"
            )

        return result
