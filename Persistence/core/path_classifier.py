from pathlib import Path


def classify_path(file_path):
    parts = tuple(part.lower() for part in Path(file_path).parts)
    name = parts[-1] if parts else ""

    def contains_sequence(sequence):
        size = len(sequence)
        return any(
            parts[i:i + size] == sequence
            for i in range(len(parts) - size + 1)
        )

    # Systemd Timers
    if name.endswith(".timer") and (
        contains_sequence(("systemd", "system"))
        or contains_sequence(("systemd", "user"))
        or contains_sequence(("tests", "watch_target", "timers"))
    ):
        return "systemd_timer"

    # Systemd Services
    if name.endswith(".service") and (
        contains_sequence(("systemd", "system"))
        or contains_sequence(("systemd", "user"))
        or contains_sequence(("tests", "watch_target", "systemd"))
    ):
        return "systemd_service"

    # Cron Jobs
    cron_dirs = {
        "cron.d",
        "cron.hourly",
        "cron.daily",
        "cron.weekly",
        "cron.monthly",
    }

    if (
        any(part in cron_dirs for part in parts)
        or contains_sequence(("var", "spool", "cron"))
        or name == "crontab"
        or contains_sequence(("tests", "watch_target", "cron"))
    ):
        return "cron"

    # Shell Startup Files
    startup_names = {
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zlogin",
    }

    if (
        name in startup_names
        or contains_sequence(("etc", "profile.d"))
        or name == "bash.bashrc"
        or contains_sequence(("tests", "watch_target", "shell"))
    ):
        return "shell_startup"

    # SSH Authorized Keys
    if (
        name in {"authorized_keys", "authorized_keys2"}
        and (
            ".ssh" in parts
            or contains_sequence(("tests", "watch_target", "ssh"))
        )
    ):
        return "ssh_keys"

    return "unknown"
