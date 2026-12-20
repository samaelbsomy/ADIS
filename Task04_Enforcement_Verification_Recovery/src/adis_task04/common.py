def snapshot(enforcement):
    def get(key, default=None):
        return enforcement.get(key, default) if isinstance(enforcement, dict) else getattr(enforcement, key, default)

    target = get("target", {})
    details = get("details", {})

    return {
        "finding_id": get("finding_id", "UNKNOWN"),
        "enforcement_id": get("enforcement_id", "UNKNOWN"),
        "action": get("action", "unknown"),
        "outcome": get("outcome", "unknown"),
        "target": target if isinstance(target, dict) else {},
        "details": details if isinstance(details, dict) else {},
    }
