
import ipaddress
import re
import sqlite3

from datetime import timezone

from threat_intelligence.schemas import (
    IOCCreate,
    IOC,
    utc_now,
    RuleCreate,
    ManagedRule,
    ADISRule
)


ALLOWED_CATEGORIES = {
    "ip": {
        "malicious_ip"
    },
    "domain": {
        "malicious_domain"
    },
    "file_hash": {
        "malicious_process",
        "unauthorized_execution"
    },
    "process_name": {
        "malicious_process",
        "unauthorized_execution"
    },
    "path": {
        "malicious_process",
        "unauthorized_execution",
        "protected_resource_modification"
    },
}


def normalize_ioc_value(
    ioc_type: str,
    value: str
) -> str:

    value = value.strip()

    if not value or any(
        ord(c) < 32 or ord(c) == 127
        for c in value
    ):
        raise ValueError(
            "IOC value is empty or contains control characters"
        )

    # IP Address Validation

    if ioc_type == "ip":

        if "%" in value:
            raise ValueError(
                "Scoped IP addresses are not supported"
            )

        try:
            return str(
                ipaddress.ip_address(value)
            )

        except ValueError as exc:
            raise ValueError(
                "Invalid IP address"
            ) from exc

    # Domain Validation

    if ioc_type == "domain":

        if not value.isascii():
            raise ValueError(
                "Use ASCII or Punycode domain names"
            )

        domain = value.lower()

        if domain.endswith("."):
            domain = domain[:-1]

        labels = domain.split(".")

        if (
            len(domain) > 253
            or len(labels) < 2
            or not re.search(r"[a-z]", labels[-1])
            or any(
                not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                    label
                )
                for label in labels
            )
        ):
            raise ValueError("Invalid domain name")

        return domain

    # File Hash Validation

    if ioc_type == "file_hash":

        if (
            len(value) not in (32, 40, 64, 128)
            or not re.fullmatch(
                r"[0-9a-fA-F]+",
                value
            )
        ):
            raise ValueError("Invalid file hash")

        return value.lower()

    # Process Name Validation

    if ioc_type == "process_name":

        if (
            "/" in value
            or "\\" in value
            or value in (".", "..")
        ):
            raise ValueError(
                "Expected a process name, not a path"
            )

        return value

    # Linux File Path Validation

    if ioc_type == "path":

        if (
            not value.startswith("/")
            or any(
                part in ("", ".", "..")
                for part in value.split("/")[1:]
            )
        ):
            raise ValueError(
                "Expected an absolute, unambiguous Linux path"
            )

        return value

    raise ValueError("Unsupported IOC type")


# ==========================================
# ADVANCED IOC VALIDATION
# ==========================================


def validate_ioc(
    data: dict | IOCCreate
) -> IOC:

    payload = (
        data.model_dump()
        if isinstance(data, IOCCreate)
        else data
    )

    incoming = IOCCreate.model_validate(payload)

    # Category Validation

    if (
        incoming.category.value
        not in ALLOWED_CATEGORIES[
            incoming.type.value
        ]
    ):
        raise ValueError(
            "IOC type and category do not match"
        )

    # Format Validation and Normalization

    normalized = normalize_ioc_value(
        incoming.type.value,
        incoming.value
    )

    # Expiration Validation

    expires = incoming.expires_at

    if expires is not None:

        if expires <= utc_now():
            raise ValueError("IOC is expired")

        expires = expires.astimezone(timezone.utc)

    # Create internal IOC

    result = incoming.model_dump()

    result["value"] = normalized
    result["expires_at"] = expires

    return IOCCreate.model_validate(
        result
    ).to_ioc()


# ==========================================
# ADVANCED RULE VALIDATION
# ==========================================


COMMAND_PATTERN_FIELDS = {
    "download_tool",
    "pipe_operator",
    "shell_interpreter"
}


def validate_allowed_list(
    value,
    allowed,
    field
):

    if not isinstance(value, list) or not value:

        raise ValueError(
            f"{field} must be a non-empty list"
        )

    if any(
        type(item) is not str
        or item not in allowed
        for item in value
    ):

        raise ValueError(
            f"Unsupported value in {field}"
        )

    if len(set(value)) != len(value):

        raise ValueError(
            f"Duplicate value in {field}"
        )


def validate_command_pattern(
    conditions: dict
) -> None:

    if set(conditions) != COMMAND_PATTERN_FIELDS:

        raise ValueError(
            "Unexpected or missing command pattern conditions"
        )

    validate_allowed_list(
        conditions["download_tool"],
        {"curl", "wget"},
        "download_tool"
    )

    if conditions["pipe_operator"] != "|":

        raise ValueError(
            "Unsupported pipe operator"
        )

    validate_allowed_list(
        conditions["shell_interpreter"],
        {"sh", "bash"},
        "shell_interpreter"
    )


NETWORK_BEHAVIOR_FIELDS = {
    "suspicious_beaconing": {
        "window_seconds",
        "min_connections",
        "max_interval_deviation_percent",
    },
    "network_scanning": {
        "window_seconds",
        "min_unique_ports",
        "min_unique_destinations",
    },
}

PERSISTENCE_EVENTS = {
    ("systemd", "service_created"),
    ("systemd_timer", "timer_created"),
    ("cron", "cron_modified"),
    ("shell_startup", "startup_modified"),
    ("ssh_keys", "ssh_key_added"),
}


def _validate_network_rule(rule: ADISRule) -> None:
    if rule.threat_category not in NETWORK_BEHAVIOR_FIELDS:
        raise ValueError("Unsupported network threat category")
    if rule.detection.type != "network_behavior":
        raise ValueError("Unsupported network detection type")
    conditions = rule.detection.conditions
    behavior = conditions.get("behavior")
    if (
        behavior != rule.threat_category
        or set(conditions) != NETWORK_BEHAVIOR_FIELDS[behavior] | {"behavior"}
    ):
        raise ValueError("Network behavior conditions do not match the category")
    for field in NETWORK_BEHAVIOR_FIELDS[behavior]:
        value = conditions[field]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{field} must be numeric")
        if value <= 0:
            raise ValueError(f"{field} must be positive")
    if not 1 <= conditions["window_seconds"] <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400")
    if behavior == "suspicious_beaconing":
        if not 3 <= conditions["min_connections"] <= 100000:
            raise ValueError("min_connections must be between 3 and 100000")
        if conditions["max_interval_deviation_percent"] > 100:
            raise ValueError("max_interval_deviation_percent must not exceed 100")
    else:
        if not 0 < conditions["min_unique_ports"] <= 65535:
            raise ValueError("min_unique_ports must be between 1 and 65535")
        if not 1 <= conditions["min_unique_destinations"] <= 100000:
            raise ValueError("min_unique_destinations must be between 1 and 100000")
        if max(conditions["min_unique_ports"], conditions["min_unique_destinations"]) < 2:
            raise ValueError("Network scanning must require at least two ports or destinations")


def _validate_persistence_rule(rule: ADISRule) -> None:
    if rule.threat_category != "persistence_change":
        raise ValueError("Unsupported persistence threat category")
    if rule.detection.type != "persistence_event":
        raise ValueError("Unsupported persistence detection type")
    conditions = rule.detection.conditions
    if set(conditions) - {"category", "event", "authorized", "path_contains"}:
        raise ValueError("Unsupported persistence event condition")
    if not {"category", "event", "authorized"}.issubset(conditions):
        raise ValueError("Persistence rules require category, event, and authorized")
    if (conditions["category"], conditions["event"]) not in PERSISTENCE_EVENTS:
        raise ValueError("Unsupported persistence category/event pair")
    if conditions["authorized"] is not False:
        raise ValueError("Persistence rules may match only explicitly unauthorized events")
    path_contains = conditions.get("path_contains")
    if path_contains is not None and (
        not isinstance(path_contains, str) or not path_contains.startswith("/")
        or ".." in path_contains.split("/")
    ):
        raise ValueError("path_contains must be an absolute path fragment")


def validate_rule(
    data: dict | RuleCreate
) -> ManagedRule:

    payload = (
        data.model_dump()
        if isinstance(data, RuleCreate)
        else data
    )

    incoming = RuleCreate.model_validate(
        payload
    )

    rule = incoming.rule

    # Module Validation

    if incoming.module.value == "process":
        if rule.threat_category != "process_execution":
            raise ValueError("Unsupported process threat category")
        if rule.detection.type != "command_pattern":
            raise ValueError("Unsupported process detection type")
        validate_command_pattern(rule.detection.conditions)
    elif incoming.module.value == "network":
        _validate_network_rule(rule)
    elif incoming.module.value == "persistence":
        _validate_persistence_rule(rule)
    else:
        raise ValueError("Unsupported rule module")

    # Expiration Validation

    expires = incoming.expires_at

    if expires is not None:

        if expires <= utc_now():

            raise ValueError("Rule is expired")

        expires = expires.astimezone(
            timezone.utc
        )

    # Create Managed Rule

    result = incoming.model_dump()

    result["expires_at"] = expires

    return RuleCreate.model_validate(
        result
    ).to_managed_rule()


# ==========================================
# DUPLICATE DETECTION
# ==========================================


class DuplicateError(ValueError):
    pass


# ==========================================
# IOC DUPLICATE CHECKING
# ==========================================


def ensure_unique_ioc(
    conn: sqlite3.Connection,
    ioc: IOC,
    *,
    exclude_id: str | None = None
) -> None:

    # Check duplicate ID

    existing_id = conn.execute(
        "SELECT 1 FROM iocs WHERE id = ?",
        (ioc.id,)
    ).fetchone()

    # Exclude current IOC during update

    if (
        existing_id is not None
        and ioc.id != exclude_id
    ):

        raise DuplicateError(
            "IOC ID already exists"
        )

    # Normalize incoming IOC

    normalized = normalize_ioc_value(
        ioc.type.value,
        ioc.value
    )

    # Retrieve existing IOCs of the same type

    rows = conn.execute(
        "SELECT id, value FROM iocs WHERE type = ?",
        (ioc.type.value,)
    )

    for row in rows:

        # Skip current IOC during update

        if row["id"] == exclude_id:

            continue

        try:

            existing_value = normalize_ioc_value(
                ioc.type.value,
                row["value"]
            )

        except ValueError as exc:

            raise ValueError(
                f"Existing IOC requires review: {row['id']}"
            ) from exc

        if existing_value == normalized:

            raise DuplicateError(
                f"Duplicate IOC: {row['id']}"
            )


# ==========================================
# RULE SIGNATURE
# ==========================================


def rule_signature(
    rule: ADISRule
) -> tuple:

    conditions = rule.detection.conditions

    if (
        rule.threat_category != "process_execution"
        or rule.detection.type != "command_pattern"
    ):

        raise ValueError(
            "Unsupported rule signature"
        )

    validate_command_pattern(conditions)

    return (
        rule.threat_category,
        rule.detection.type,

        tuple(sorted(
            conditions["download_tool"]
        )),

        conditions["pipe_operator"],

        tuple(sorted(
            conditions["shell_interpreter"]
        ))
    )


# ==========================================
# RULE DUPLICATE CHECKING
# ==========================================


def ensure_unique_rule(
    conn: sqlite3.Connection,
    managed: ManagedRule,
    *,
    exclude_id: str | None = None
) -> None:

    # Check duplicate rule ID

    existing_id = conn.execute(
        "SELECT 1 FROM rules WHERE rule_id = ?",
        (managed.rule.rule_id,)
    ).fetchone()

    # Exclude current rule during update

    if (
        existing_id is not None
        and managed.rule.rule_id != exclude_id
    ):

        raise DuplicateError(
            "Rule ID already exists"
        )

    # Generate incoming rule signature

    signature = rule_signature(
        managed.rule
    )

    # Retrieve rules from the same module

    rows = conn.execute(
        "SELECT rule_id, rule_json FROM rules WHERE module = ?",
        (managed.module.value,)
    )

    for row in rows:

        # Skip current rule during update

        if row["rule_id"] == exclude_id:

            continue

        try:

            existing = ADISRule.model_validate_json(
                row["rule_json"]
            )

            if (
                existing.threat_category
                != managed.rule.threat_category

                or existing.detection.type
                != managed.rule.detection.type
            ):

                continue

            existing_signature = rule_signature(
                existing
            )

        except ValueError as exc:

            raise ValueError(
                f"Existing rule requires review: {row['rule_id']}"
            ) from exc

        if existing_signature == signature:

            raise DuplicateError(
                f"Duplicate detection rule: {row['rule_id']}"
            )
