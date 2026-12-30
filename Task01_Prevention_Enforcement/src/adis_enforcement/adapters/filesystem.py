"""Filesystem adapter: block execution of a binary / protect a resource from modification."""
from __future__ import annotations

import hashlib
import os
import stat
from typing import Any, Dict

from ..models import Action, Outcome
from .base import Adapter, AdapterResult, Rejected, Runner, default_runner

HARD_PROTECTED_PREFIXES = ("/proc", "/sys", "/dev", "/boot")
_HARD_FILES = ("/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash",
               "/usr/bin/busybox", "/sbin/init", "/usr/lib/systemd/systemd", "/etc/passwd",
               "/etc/shadow", "/etc/sudoers")
# Compare on RESOLVED paths: /bin/sh is usually a symlink to dash.
HARD_PROTECTED_FILES = frozenset(os.path.realpath(p) for p in _HARD_FILES) | frozenset(_HARD_FILES)
# Core system binary directories are never modified automatically.
HARD_PROTECTED_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/usr/lib", "/usr/lib64")


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_path(raw: Any, policy) -> str:
    if not isinstance(raw, str) or not raw.startswith("/"):
        raise Rejected(f"path must be absolute: {raw!r}")
    path = os.path.realpath(raw)
    if path == "/" or any(path == p or path.startswith(p + "/") for p in HARD_PROTECTED_PREFIXES):
        raise Rejected(f"{path} is in a system area that is never modified")
    if any(path.startswith(os.path.realpath(d) + "/") for d in HARD_PROTECTED_DIRS):
        raise Rejected(f"{path} is in a core system binary directory that is never modified automatically")
    if path in HARD_PROTECTED_FILES or path in {os.path.realpath(p) for p in policy.p("paths") + policy.a("paths")}:
        raise Rejected(f"{path} is protected/allowlisted by policy")
    if not os.path.exists(path):
        raise Rejected(f"{path} does not exist")
    return path


class FilesystemAdapter(Adapter):
    actions = [Action.BLOCK_EXECUTION.value, Action.PROTECT_FILE.value]

    def __init__(self, runner: Runner = default_runner):
        self.run = runner

    def check(self, action, target: Dict[str, Any], policy) -> None:
        path = _validate_path(target.get("path"), policy)
        if action == Action.BLOCK_EXECUTION.value and not os.path.isfile(path):
            raise Rejected(f"{path} is not a regular file")

    def apply(self, action, target: Dict[str, Any], policy) -> AdapterResult:
        path = _validate_path(target.get("path"), policy)
        return self._block_exec(path) if action == Action.BLOCK_EXECUTION.value else self._protect(path)

    def _block_exec(self, path: str) -> AdapterResult:
        if not os.path.isfile(path):
            raise Rejected(f"{path} is not a regular file")
        current = os.stat(path)
        mode = stat.S_IMODE(current.st_mode)
        details = {"path": path, "device": current.st_dev, "inode": current.st_ino,
                   "original_mode": oct(mode), "sha256": _sha256_file(path)}
        if not mode & 0o111:
            return AdapterResult(Outcome.ALREADY_APPLIED.value, f"{path} already not executable", details)
        try:
            os.chmod(path, mode & ~0o111)
        except PermissionError as e:
            return AdapterResult(Outcome.FAILED.value, f"permission denied: {e}", details)
        updated = os.stat(path)
        details["device"], details["inode"] = updated.st_dev, updated.st_ino
        details["new_mode"] = oct(stat.S_IMODE(updated.st_mode))
        return AdapterResult(Outcome.EXECUTED.value, f"removed execute permission from {path}", details)

    def _protect(self, path: str) -> AdapterResult:
        rc, out, _ = self.run(["lsattr", "-d", path])
        current = os.stat(path)
        details = {"path": path, "device": current.st_dev, "inode": current.st_ino,
                   "mechanism": "chattr +i"}
        if rc == 0 and out.split() and "i" in out.split()[0]:
            return AdapterResult(Outcome.ALREADY_APPLIED.value, f"{path} already immutable", details)
        rc, _, err = self.run(["chattr", "+i", path])
        if rc != 0:
            return AdapterResult(Outcome.FAILED.value, f"chattr +i failed: {err.strip() or rc}", details)
        return AdapterResult(Outcome.EXECUTED.value, f"set immutable flag on {path}", details)
