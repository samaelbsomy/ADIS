"""Conservative, explicitly-authorized recovery procedures."""
import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from .common import snapshot
from .models import RecoveryResult

@dataclass(frozen=True)
class RecoveryPolicy:
    allowed_actions: frozenset = field(default_factory=lambda: frozenset({"block_execution"}))
    require_authorization: bool = True
    forbidden_prefixes: tuple = ("/proc", "/sys", "/dev", "/boot", "/bin", "/sbin",
                                  "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/usr/lib", "/usr/lib64")

class RecoveryManager:
    def __init__(self, policy=None):
        self.policy = policy or RecoveryPolicy()

    def recover(self, enforcement, *, authorized=False):
        s = snapshot(enforcement)
        action = str(s["action"])
        if self.policy.require_authorization and not authorized:
            return RecoveryResult.create(enforcement, "rejected", "Recovery requires explicit authorization.")
        if action not in self.policy.allowed_actions:
            return RecoveryResult.create(enforcement, "rejected",
                f"Recovery for {action!r} is not in the predefined safe-action allowlist.")
        if s["outcome"] == "already_applied":
            return RecoveryResult.create(
                enforcement, "rejected",
                "Cannot recover an already-applied action because no state change was made by this enforcement."
            )
        if s["outcome"] != "executed":
            return RecoveryResult.create(enforcement, "rejected", f"Cannot recover outcome {s['outcome']!r}.")
        if action == "block_execution":
            return self._restore_execution(enforcement, s)
        return RecoveryResult.create(enforcement, "rejected", f"No recovery procedure for {action!r}.")


    def _restore_execution(self, enforcement, s):
        d = s["details"]
        path = d.get("path")

        if not isinstance(path, str) or not os.path.isabs(path):
            return RecoveryResult.create(
                enforcement, "rejected",
                "No absolute path in recovery evidence."
            )

        real = os.path.realpath(path)

        if real != path:
            return RecoveryResult.create(
                enforcement, "rejected",
                "Refusing symlink or unresolved path."
            )

        if real == "/" or any(
            real == p or real.startswith(p.rstrip("/") + "/")
            for p in self.policy.forbidden_prefixes
        ):
            return RecoveryResult.create(
                enforcement, "rejected",
                "Target is in a protected system path."
            )

        raw_original = d.get("original_mode")
        raw_new = d.get("new_mode")

        if (
            not isinstance(raw_original, str)
            or not isinstance(raw_new, str)
            or not raw_original.startswith("0o")
            or not raw_new.startswith("0o")
        ):
            return RecoveryResult.create(
                enforcement, "rejected",
                "Original/new permission modes are missing or invalid."
            )

        try:
            original = int(raw_original, 8)
            new = int(raw_new, 8)
        except ValueError:
            return RecoveryResult.create(
                enforcement, "rejected",
                "Original/new permission modes are invalid octal values."
            )

        if not (0 <= original <= 0o777 and 0 <= new <= 0o777):
            return RecoveryResult.create(
                enforcement, "rejected",
                "Permission mode is outside the allowed range."
            )

        expected_device = d.get("device")
        expected_inode = d.get("inode")

        if (
            isinstance(expected_device, bool)
            or not isinstance(expected_device, int)
            or isinstance(expected_inode, bool)
            or not isinstance(expected_inode, int)
            or expected_device < 0
            or expected_inode <= 0
        ):
            return RecoveryResult.create(
                enforcement, "rejected",
                "File identity evidence (device/inode) is missing or invalid; refusing recovery."
            )
        fd = None

        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW
            flags |= getattr(os, "O_CLOEXEC", 0)

            fd = os.open(real, flags)

            st = os.fstat(fd)

            if not stat.S_ISREG(st.st_mode):
                return RecoveryResult.create(
                    enforcement, "rejected",
                    "Target is not a regular file."
                )

            if (
                st.st_dev != expected_device
                or st.st_ino != expected_inode
            ):
                return RecoveryResult.create(
                    enforcement, "rejected",
                    "File identity mismatch; target may have been replaced."
                )

            expected_sha256 = d.get("sha256")
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not re.fullmatch(
                    r"[a-fA-F0-9]{64}", expected_sha256
                ):
                    return RecoveryResult.create(
                        enforcement, "rejected",
                        "Recorded file content identity is invalid."
                    )
                digest = hashlib.sha256()
                with os.fdopen(os.dup(fd), "rb") as content:
                    for chunk in iter(lambda: content.read(1024 * 1024), b""):
                        digest.update(chunk)
                if digest.hexdigest() != expected_sha256.lower():
                    return RecoveryResult.create(
                        enforcement, "rejected",
                        "File content identity mismatch; target may have been replaced."
                    )

            current = stat.S_IMODE(st.st_mode)

            if current != new:
                return RecoveryResult.create(
                    enforcement, "rejected",
                    f"Current mode {oct(current)} differs from recorded mode "
                    f"{oct(new)}; refusing to overwrite later changes.",
                    before={"path": real, "mode": oct(current)}
                )

            os.fchmod(fd, original)

            after_stat = os.fstat(fd)
            after = stat.S_IMODE(after_stat.st_mode)

            if after != original:
                return RecoveryResult.create(
                    enforcement, "failed",
                    "Restored mode does not match original mode.",
                    before={"path": real, "mode": oct(current)},
                    after={"path": real, "mode": oct(after)}
                )

            return RecoveryResult.create(
                enforcement, "recovered",
                "Original file permissions restored.",
                before={"path": real, "mode": oct(current)},
                after={"path": real, "mode": oct(after)}
            )

        except OSError as exc:
            return RecoveryResult.create(
                enforcement, "failed",
                f"Could not restore permissions: {exc}"
            )

        finally:
            if fd is not None:
                os.close(fd)
