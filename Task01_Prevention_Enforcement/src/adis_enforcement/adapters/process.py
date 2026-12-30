"""Process adapter: terminate a confirmed-malicious process safely."""
from __future__ import annotations

import os
import signal
import time
from typing import Any, Dict, Optional

from ..models import Action, Outcome
from .base import Adapter, AdapterResult, Rejected


def read_proc_exe(pid: int) -> Optional[str]:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def read_proc_starttime(pid: int) -> Optional[int]:
    """Start time in clock ticks since boot (field 22 of /proc/<pid>/stat)."""
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return int(fh.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def proc_state(pid: int) -> Optional[str]:
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return None


def is_alive(pid: int) -> bool:
    st = proc_state(pid)
    return st is not None and st not in ("Z", "X")


class ProcessAdapter(Adapter):
    actions = [Action.TERMINATE_PROCESS.value]

    def check(self, action, target: Dict[str, Any], policy) -> Optional[AdapterResult]:
        pid = target.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            raise Rejected(f"invalid or protected pid: {pid!r}")
        if pid == os.getpid() or pid == os.getppid():
            raise Rejected("refusing to terminate ADIS itself or its parent")
        if not is_alive(pid):
            return AdapterResult(Outcome.ALREADY_APPLIED.value, f"pid {pid} is not running", {"pid": pid})

        exe = read_proc_exe(pid)
        if exe is None:
            raise Rejected(f"pid {pid} has no executable (kernel thread or inaccessible)")

        # PID-reuse guard: the process we were told about must be the one we kill.
        want_exe = target.get("exe")
        if want_exe and os.path.realpath(want_exe) != os.path.realpath(exe.removesuffix(" (deleted)")):
            raise Rejected(f"pid {pid} executable mismatch (expected {want_exe}, found {exe}); possible PID reuse")
        want_start = target.get("start_time")
        if want_start is not None and read_proc_starttime(pid) != want_start:
            raise Rejected(f"pid {pid} start time mismatch; possible PID reuse")

        exe = exe.removesuffix(" (deleted)")   # a replaced binary stays protected
        name = os.path.basename(exe)
        if name in policy.p("process_names"):
            raise Rejected(f"process {name!r} is protected by policy")
        if exe in policy.p("paths") or exe in policy.a("process_paths"):
            raise Rejected(f"executable {exe} is protected/allowlisted")
        return None

    def apply(self, action, target: Dict[str, Any], policy) -> AdapterResult:
        early = self.check(action, target, policy)
        if early is not None:
            return early
        pid = target["pid"]
        exe = (read_proc_exe(pid) or "").removesuffix(" (deleted)")
        name = os.path.basename(exe)
        details = {"pid": pid, "exe": exe, "start_time": read_proc_starttime(pid)}
        try:
            os.kill(pid, signal.SIGTERM)
            details["signal"] = "SIGTERM"
            deadline = time.time() + policy.terminate_grace_seconds
            while time.time() < deadline and is_alive(pid):
                time.sleep(0.05)
            if is_alive(pid):
                os.kill(pid, signal.SIGKILL)
                details["signal"] = "SIGKILL"
                time.sleep(0.2)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            return AdapterResult(Outcome.FAILED.value, f"permission denied killing pid {pid}: {e}", details)

        if is_alive(pid):
            return AdapterResult(Outcome.FAILED.value, f"pid {pid} still running after signals", details)
        return AdapterResult(Outcome.EXECUTED.value, f"terminated pid {pid} ({name}) with {details['signal']}", details)
