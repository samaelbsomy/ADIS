import os
import stat


RULE_ID = "PRIV-003"
RULE_NAME = "Unexpected Privileged Executable Invocation"

TRUSTED_PRIVILEGED_EXECUTABLES = {
    "/usr/bin/sudo",
    "/usr/bin/passwd",
    "/usr/bin/chsh",
    "/usr/bin/gpasswd",
    "/usr/bin/crontab",
    "/usr/bin/chage",
    "/usr/bin/ssh-agent",
    "/usr/bin/chfn",
    "/usr/bin/su",
    "/usr/bin/newgrp",
    "/usr/bin/mount",
    "/usr/bin/fusermount3",
    "/usr/bin/umount",
    "/usr/bin/pkexec",
    "/usr/bin/expiry",
    "/usr/sbin/unix_chkpwd",
    "/usr/sbin/pam_extrausers_chkpwd",
    "/usr/sbin/pppd",
    "/usr/bin/ping",
    "/usr/bin/mtr-packet",
}


def get_identity(event):
    identity = event.get("identity_snapshot")

    if isinstance(identity, dict):
        return identity

    return event


def inspect_executable(path, metadata_cache):
    try:
        resolved_path = os.path.realpath(path)
        file_stat = os.stat(resolved_path)
    except (OSError, TypeError, ValueError):
        return None

    if not stat.S_ISREG(file_stat.st_mode):
        return None

    cache_key = (
        resolved_path,
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_mode,
        file_stat.st_uid,
        file_stat.st_gid,
        file_stat.st_mtime_ns,
        file_stat.st_ctime_ns,
    )

    if cache_key in metadata_cache:
        return metadata_cache[cache_key]

    suid = bool(file_stat.st_mode & stat.S_ISUID)
    sgid = bool(file_stat.st_mode & stat.S_ISGID)

    try:
        capability_data = os.getxattr(
            resolved_path,
            "security.capability",
        )
        has_file_capabilities = bool(capability_data)
    except (OSError, AttributeError):
        has_file_capabilities = False

    metadata = {
        "path": resolved_path,
        "suid": suid,
        "sgid": sgid,
        "file_capabilities": has_file_capabilities,
        "owner_uid": file_stat.st_uid,
        "owner_gid": file_stat.st_gid,
        "mode": oct(stat.S_IMODE(file_stat.st_mode)),
    }

    metadata_cache[cache_key] = metadata
    return metadata


def has_audit_file_capabilities(capabilities):
    if not isinstance(capabilities, dict):
        return False

    permitted = capabilities.get("file_permitted")
    inheritable = capabilities.get("file_inheritable")
    effective = capabilities.get("file_effective")

    has_permitted = permitted not in (None, "", "none", "0")
    has_inheritable = inheritable not in (None, "", "none", "0")
    has_effective = str(effective).lower() in ("1", "true", "yes")

    return has_permitted or has_inheritable or has_effective


def detect_privileged_executions(
    events,
    trusted_executables=None,
    metadata_cache=None,
):
    trusted_executables = (
        TRUSTED_PRIVILEGED_EXECUTABLES
        if trusted_executables is None
        else trusted_executables
    )

    metadata_cache = (
        {}
        if metadata_cache is None
        else metadata_cache
    )

    trusted_paths = {
        os.path.realpath(path)
        for path in trusted_executables
    }

    findings = []

    for event in events:
        if event.get("execution_status") != "success":
            continue

        executable = event.get("executable")

        if not isinstance(executable, str) or not executable:
            continue

        if not os.path.isabs(executable):
            continue

        metadata = inspect_executable(executable, metadata_cache)
        audit_capabilities = event.get("file_capabilities")
        audit_has_capabilities = has_audit_file_capabilities(
            audit_capabilities
        )

        if metadata is None and not audit_has_capabilities:
            continue

        if metadata is None:
            metadata = {
                "path": os.path.realpath(executable),
                "suid": False,
                "sgid": False,
                "file_capabilities": False,
                "owner_uid": None,
                "owner_gid": None,
                "mode": None,
            }

        privilege_types = []

        if metadata["suid"]:
            privilege_types.append("SUID")

        if metadata["sgid"]:
            privilege_types.append("SGID")

        if metadata["file_capabilities"] or audit_has_capabilities:
            privilege_types.append("FILE_CAPABILITIES")

        if not privilege_types:
            continue

        if metadata["path"] in trusted_paths:
            continue

        identity = get_identity(event)

        auid = identity.get("auid")
        uid = identity.get("uid")
        euid = identity.get("euid")

        severity = (
            "high"
            if metadata["suid"] and metadata["owner_uid"] == 0
            else "medium"
        )

        reason = (
            "An executable with special privileges was launched "
            "but is not present in the trusted executable policy."
        )

        findings.append({
            "finding_id": (
                f"{event.get('event_id', 'unknown')}-{RULE_ID}"
            ),
            "rule_id": RULE_ID,
            "rule_name": RULE_NAME,
            "severity": severity,
            "confidence": 0.85,
            "reason": reason,
            "evidence": {
                "executable": metadata["path"],
                "privilege_types": privilege_types,
                "file_metadata": metadata,
                "audit_file_capabilities": audit_capabilities,
                "capability_evidence_source": (
                    "auditd_and_filesystem"
                    if audit_has_capabilities and metadata["file_capabilities"]
                    else "auditd"
                    if audit_has_capabilities
                    else "filesystem"
                ),
                "uid": uid,
                "euid": euid,
                "auid": auid,
                "comm": event.get("comm"),
                "command_line": event.get("command_line"),
                "classification": "untrusted_privileged_executable",
            },
            "event_reference": event.get("event_id"),
        })

    return findings
