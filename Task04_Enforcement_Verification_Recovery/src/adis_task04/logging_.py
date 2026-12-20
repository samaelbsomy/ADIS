"""Append-only JSONL logger with restrictive file handling."""
import json
import os
import stat
from threading import Lock


class Task04Logger:
    def __init__(self, path):
        self.path = os.fspath(path)
        self._lock = Lock()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)

    def write(self, result):
        line = json.dumps(
            result.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )

        with self._lock:
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            flags |= getattr(os, "O_CLOEXEC", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)

            fd = os.open(self.path, flags, 0o600)

            try:
                file_stat = os.fstat(fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    raise OSError("Log destination is not a regular file.")

                os.fchmod(fd, 0o600)

                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fd = -1
                    fh.write(line + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
