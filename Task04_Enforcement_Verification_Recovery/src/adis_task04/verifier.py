"""Read-only verification of Task 01 EnforcementResult objects."""
import ipaddress
import os
import re
import stat
import subprocess
from .common import snapshot
from .models import VerificationResult

def default_runner(argv):
    try:
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=10, shell=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)

def _proc_starttime(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            return int(fh.read().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None
def _proc_state(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            data = fh.read()

        fields = data.rsplit(")", 1)[1].strip().split()
        return fields[0]
    except (OSError, ValueError, IndexError):
        return None
class EnforcementVerifier:
    def __init__(self, runner=default_runner):
        self.run = runner

    def verify(self, enforcement):
        s = snapshot(enforcement)
        base = dict(enforcement_id=str(s["enforcement_id"]), finding_id=str(s["finding_id"]), action=str(s["action"]))
        if s["outcome"] == "dry_run":
            return VerificationResult(**base, status="inconclusive", message="Dry-run made no system changes.")
        if s["outcome"] not in ("executed", "already_applied"):
            return VerificationResult(**base, status="not_verified",
                message=f"Enforcement outcome was {s['outcome']!r}; success is not claimed.")
        action, target, details = s["action"], s["target"], s["details"]
        try:
            if action == "terminate_process":
                return self._process(base, target, details)
            if action in ("block_ip", "block_domain"):
                return self._network(base, details)
            if action == "block_execution":
                return self._execution(base, details)
            if action == "protect_file":
                return self._immutable(base, details)
            return VerificationResult(**base, status="unsupported", message=f"Unsupported action {action!r}.")
        except Exception as exc:
            return VerificationResult(**base, status="inconclusive",
                message=f"Verification error: {type(exc).__name__}: {exc}")

    def _process(self, base, target, details):
        pid = details.get("pid", target.get("pid"))

        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return VerificationResult(
                **base, status="inconclusive",
                message="Missing or invalid PID."
            )

        expected = details.get("start_time", target.get("start_time"))
        current = _proc_starttime(pid)
        state = _proc_state(pid)

        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return VerificationResult(
                **base, status="verified",
                message=f"Process {pid} is not running.",
                evidence={"pid": pid, "alive": False}
            )
        except (PermissionError, OSError) as exc:
            return VerificationResult(
                **base, status="inconclusive",
                message=f"Cannot confirm process status: {exc}",
                evidence={"pid": pid}
            )

        if current is None or state is None:
            return VerificationResult(
                **base, status="inconclusive",
                message="Cannot read process metadata; termination cannot be confirmed.",
                evidence={"pid": pid}
            )

        if expected is not None and current != expected:
            return VerificationResult(
                **base, status="inconclusive",
                message="PID may have been reused.",
                evidence={
                    "pid": pid,
                    "expected_start_time": expected,
                    "current_start_time": current
                }
            )

        if state in ("Z", "X"):
            return VerificationResult(
                **base, status="verified",
                message=f"Process {pid} has exited (state {state}).",
                evidence={"pid": pid, "state": state, "start_time": current}
            )

        return VerificationResult(
            **base, status="not_verified",
            message=f"Process {pid} is still running.",
            evidence={"pid": pid, "alive": True, "state": state,
                      "start_time": current}
        )



    def _network(self, base, details):
        backend = details.get("backend", "nft")
        blocked = details.get("blocked", [])

        if backend not in ("nft", "iptables"):
            return VerificationResult(**base, status="unsupported",
                message=f"Unsupported backend {backend!r}.")

        if not isinstance(blocked, list) or not blocked:
            return VerificationResult(**base, status="inconclusive",
                message="No blocked-IP evidence was recorded.")

        checks = []
        for item in blocked:
            if not isinstance(item, dict):
                return VerificationResult(**base, status="inconclusive",
                    message="Invalid blocked-IP evidence.")

            raw_ip = item.get("ip")
            try:
                parsed_ip = ipaddress.ip_address(raw_ip) if isinstance(raw_ip, str) else None
            except ValueError:
                parsed_ip = None

            if parsed_ip is None:
                return VerificationResult(**base, status="inconclusive",
                    message="Missing or invalid IP address.")

            ip = str(parsed_ip)
            rules = item.get("rules", [])
            if not isinstance(rules, list) or not rules:
                return VerificationResult(**base, status="inconclusive",
                    message=f"No firewall rules recorded for {ip}.")

            for rule in rules:
                if not isinstance(rule, dict):
                    return VerificationResult(**base, status="inconclusive",
                        message="Invalid firewall rule evidence.")

                chain = rule.get("chain")
                if not isinstance(chain, str) or not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", chain
                ):
                    return VerificationResult(**base, status="inconclusive",
                        message="Missing or invalid firewall chain.")

                if backend == "nft":
                    rule_text = rule.get("rule")
                    if not isinstance(rule_text, str) or not rule_text.strip():
                        return VerificationResult(**base, status="inconclusive",
                            message="Missing nftables rule text.")

                    rc, out, err = self.run([
                        "nft", "list", "chain", "inet", "adis", chain
                    ])
                    if rc != 0:
                        return VerificationResult(**base, status="inconclusive",
                            message=f"Cannot inspect nftables chain: {str(err).strip() or rc}")

                    present = any(
                        line.strip().split(" # handle", 1)[0].strip() == rule_text.strip()
                        for line in out.splitlines()
                    )

                else:
                    if chain not in ("INPUT", "OUTPUT", "FORWARD"):
                        return VerificationResult(**base, status="inconclusive",
                            message=f"Invalid iptables chain {chain!r}.")

                    tool = "ip6tables" if parsed_ip.version == 6 else "iptables"
                    flag = "-d" if chain == "OUTPUT" else "-s"
                    rc, out, err = self.run([
                        tool, "-C", chain, flag, ip, "-j", "DROP"
                    ])

                    if rc not in (0, 1):
                        return VerificationResult(**base, status="inconclusive",
                            message=f"Cannot inspect iptables rule: {str(err).strip() or rc}")

                    present = rc == 0

                checks.append({
                    "ip": ip, "chain": chain,
                    "present": present, "error": err
                })

        if all(check["present"] for check in checks):
            status, message = "verified", "All recorded firewall rules are present."
        else:
            status, message = "not_verified", "One or more recorded firewall rules are missing."

        return VerificationResult(
            **base, status=status, message=message,
            evidence={"checks": checks}
        )

    def _execution(self, base, details):
        path = details.get("path")
        device = details.get("device")
        inode = details.get("inode")

        if not isinstance(path, str) or not os.path.isabs(path):
            return VerificationResult(
                **base, status="inconclusive",
                message="Missing absolute file path."
            )

        if (
            isinstance(device, bool) or not isinstance(device, int)
            or isinstance(inode, bool) or not isinstance(inode, int)
            or inode <= 0
        ):
            return VerificationResult(
                **base, status="inconclusive",
                message="Missing or invalid file identity."
            )

        try:
            file_stat = os.lstat(path)

            if stat.S_ISLNK(file_stat.st_mode):
                return VerificationResult(
                    **base, status="inconclusive",
                    message="Symbolic links are not accepted."
                )

            if file_stat.st_dev != device or file_stat.st_ino != inode:
                return VerificationResult(
                    **base, status="inconclusive",
                    message="File identity has changed."
                )

            mode = stat.S_IMODE(file_stat.st_mode)

        except OSError as exc:
            return VerificationResult(
                **base, status="inconclusive",
                message=f"Cannot inspect file: {exc}"
            )

        executable = bool(mode & 0o111)
        blocked = not executable

        return VerificationResult(
            **base,
            status="verified" if blocked else "not_verified",
            message=f"Execute permission is {'removed' if blocked else 'still present'}.",
            evidence={
                "path": path,
                "mode": oct(mode),
                "executable": executable,
                "device": file_stat.st_dev,
                "inode": file_stat.st_ino
            }
        )
    def _immutable(self, base, details):
        path = details.get("path")
        device = details.get("device")
        inode = details.get("inode")

        if not isinstance(path, str) or not os.path.isabs(path):
            return VerificationResult(
                **base, status="inconclusive",
                message="Missing absolute file path."
            )

        if (
            isinstance(device, bool) or not isinstance(device, int)
            or isinstance(inode, bool) or not isinstance(inode, int)
            or inode <= 0
        ):
            return VerificationResult(
                **base, status="inconclusive",
                message="Missing or invalid file identity."
            )

        try:
            file_stat = os.lstat(path)

            if stat.S_ISLNK(file_stat.st_mode):
                return VerificationResult(
                    **base, status="inconclusive",
                    message="Symbolic links are not accepted."
                )

            if file_stat.st_dev != device or file_stat.st_ino != inode:
                return VerificationResult(
                    **base, status="inconclusive",
                    message="File identity has changed."
                )

        except OSError as exc:
            return VerificationResult(
                **base, status="inconclusive",
                message=f"Cannot inspect file: {exc}"
            )

        rc, out, err = self.run(["lsattr", "-d", path])

        if rc != 0:
            return VerificationResult(
                **base, status="inconclusive",
                message=f"lsattr failed: {err.strip() or rc}"
            )

        fields = out.split()
        if not fields:
            return VerificationResult(
                **base, status="inconclusive",
                message="Cannot read file attributes."
            )

        flags = fields[0]
        immutable = "i" in flags

        return VerificationResult(
            **base,
            status="verified" if immutable else "not_verified",
            message=f"Immutable flag is {'set' if immutable else 'not set'}.",
            evidence={
                "path": path,
                "attributes": flags,
                "device": file_stat.st_dev,
                "inode": file_stat.st_ino
            }
        )
