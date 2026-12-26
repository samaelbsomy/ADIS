from itertools import combinations

from Task03_Cross_Module_Threat_Correlation.correlation_rules import (
    get_nested_value,
    load_correlation_rules
)
from Task03_Cross_Module_Threat_Correlation.incident_builder import build_incident


def _deduplicate_findings(findings):
    unique = {}

    for finding in findings:
        finding_id = finding.get("finding_id")

        if not finding_id:
            continue

        unique.setdefault(str(finding_id), finding)

    return list(unique.values())


def _valid_timestamp(finding):
    value = finding.get("timestamp")

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None

    return float(value)


def _matches_rule(findings, rule):
    field = rule["match_field"]
    window = float(rule["window_seconds"])
    minimum = int(rule.get("min_findings", 2))
    distinct_modules = rule.get("require_distinct_modules", True)

    groups = {}

    for finding in findings:
        value = get_nested_value(finding, field)
        timestamp = _valid_timestamp(finding)

        if value is None or value == "" or timestamp is None:
            continue

        key = str(value)
        groups.setdefault(key, []).append((timestamp, finding))

    incidents = []
    seen_groups = set()

    for correlation_value, entries in groups.items():
        entries.sort(key=lambda item: item[0])

        candidates = []

        for start in range(len(entries)):
            start_time = entries[start][0]

            matched = [
                finding
                for timestamp, finding in entries[start:]
                if timestamp - start_time <= window
            ]

            if len(matched) < minimum:
                continue

            modules = {
                finding.get("source_module")
                for finding in matched
                if finding.get("source_module")
            }

            if distinct_modules and len(modules) < 2:
                continue

            ids = tuple(sorted(
                str(finding.get("finding_id"))
                for finding in matched
            ))

            candidates.append((ids, matched))

        # Keep maximal groups and avoid duplicate/subset incidents.
        for ids, matched in candidates:
            id_set = set(ids)

            if any(
                id_set < set(other_ids)
                for other_ids, _ in candidates
            ):
                continue

            signature = (
                rule["rule_id"],
                correlation_value,
                ids
            )

            if signature in seen_groups:
                continue

            seen_groups.add(signature)
            incidents.append(
                build_incident(rule, matched, correlation_value)
            )

    return incidents


def correlate_findings(findings, rules=None):
    unique_findings = _deduplicate_findings(findings)

    if rules is None:
        rules = load_correlation_rules()

    incidents = []

    for rule in rules:
        incidents.extend(_matches_rule(unique_findings, rule))

    # One incident per unique incident ID.
    unique_incidents = {}

    for incident in incidents:
        unique_incidents[incident["incident_id"]] = incident

    return sorted(
        unique_incidents.values(),
        key=lambda item: (
            item.get("timestamp_start") is None,
            item.get("timestamp_start") or 0
        )
    )
