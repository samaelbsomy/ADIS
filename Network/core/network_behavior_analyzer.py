from collections import defaultdict
from datetime import datetime, timezone
from statistics import median

from core.network_rule_loader import NetworkRuleLoader
from core.network_allowlist_loader import NetworkAllowlistLoader
from core.network_allowlist import NetworkAllowlist
from core.authorized_scanner_loader import AuthorizedScannerLoader
from core.authorized_scanner import AuthorizedScanner


class NetworkBehaviorAnalyzerError(Exception):
    """Raised when network behavior analysis cannot be completed safely."""


class NetworkBehaviorAnalyzer:

    BEHAVIOR_CATEGORIES = {
        "suspicious_beaconing",
        "network_scanning",
    }

    def __init__(
        self,
        rules=None,
        allowlist=None,
        authorized_scanner=None,
    ):
        try:
            if rules is None:
                rules = NetworkRuleLoader().load_all()

            if allowlist is None:
                exceptions = NetworkAllowlistLoader().load_all()
                allowlist = NetworkAllowlist(exceptions)

            if authorized_scanner is None:
                authorizations = AuthorizedScannerLoader().load_all()
                authorized_scanner = AuthorizedScanner(authorizations)

        except Exception as error:
            raise NetworkBehaviorAnalyzerError(
                f"Failed to initialize analyzer dependencies: {error}"
            ) from error

        if not isinstance(rules, list):
            raise NetworkBehaviorAnalyzerError(
                "Rules must be provided as a list"
            )

        self.rules = rules
        self.allowlist = allowlist
        self.authorized_scanner = authorized_scanner
        self.behavior_rules = {}

        for rule in self.rules:
            if not isinstance(rule, dict):
                raise NetworkBehaviorAnalyzerError(
                    "Each rule must be a dictionary"
                )

            if (
                rule.get("enabled") is True
                and rule.get("status") == "active"
                and rule.get("threat_category") in self.BEHAVIOR_CATEGORIES
            ):
                category = rule["threat_category"]

                if category in self.behavior_rules:
                    raise NetworkBehaviorAnalyzerError(
                        f"Duplicate behavior rule category: {category}"
                    )

                self.behavior_rules[category] = rule

        self._validate_dependencies()

    def _validate_dependencies(self):
        if not callable(getattr(self.allowlist, "is_allowed", None)):
            raise NetworkBehaviorAnalyzerError(
                "Allowlist must provide an is_allowed method"
            )

        if not callable(
            getattr(self.authorized_scanner, "is_authorized", None)
        ):
            raise NetworkBehaviorAnalyzerError(
                "Authorized scanner must provide an is_authorized method"
            )

    @staticmethod
    def _parse_timestamp(value):
        if not isinstance(value, str):
            return None

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if parsed.tzinfo is None or parsed.utcoffset() is None:
                return None

            return parsed.astimezone(timezone.utc)

        except (ValueError, TypeError, OverflowError):
            return None

    @staticmethod
    def _is_outbound_connection(event):
        return (
            event.get("event_type") == "connection"
            and event.get("direction") == "outbound"
            and event.get("connection_status") == "established"
        )

    @staticmethod
    def _is_outbound_scan_event(event):
        return (
            event.get("event_type") in {
                "connection",
                "connection_attempt",
            }
            and event.get("direction") == "outbound"
            and isinstance(event.get("destination_ip"), str)
            and isinstance(event.get("destination_port"), int)
            and not isinstance(event.get("destination_port"), bool)
        )

    @staticmethod
    def _interval_deviation(intervals):
        if not intervals:
            return None, None

        typical_interval = median(intervals)

        if typical_interval <= 0:
            return typical_interval, float("inf")

        maximum_deviation = max(
            abs(interval - typical_interval) / typical_interval * 100
            for interval in intervals
        )

        return typical_interval, maximum_deviation

    def _detect_beaconing(self, events):
        rule = self.behavior_rules.get("suspicious_beaconing")

        if rule is None:
            return []

        conditions = rule["conditions"]["behavior"]
        window_seconds = conditions["window_seconds"]
        minimum_connections = conditions["min_connections"]
        maximum_deviation = conditions["max_interval_deviation_percent"]

        grouped_events = defaultdict(list)

        for event in events:
            if not self._is_outbound_connection(event):
                continue

            timestamp = self._parse_timestamp(event.get("timestamp"))

            if timestamp is None or self.allowlist.is_allowed(event):
                continue

            flow_key = (
                event.get("source_ip"),
                event.get("destination_ip"),
                event.get("destination_port"),
                event.get("protocol"),
                event.get("process_name"),
            )

            grouped_events[flow_key].append(timestamp)

        findings = []

        for flow_key, timestamps in grouped_events.items():
            timestamps.sort()

            for start_index in range(len(timestamps)):
                start_time = timestamps[start_index]
                window_timestamps = []

                for timestamp in timestamps[start_index:]:
                    elapsed = (timestamp - start_time).total_seconds()

                    if elapsed > window_seconds:
                        break

                    window_timestamps.append(timestamp)

                if len(window_timestamps) < minimum_connections:
                    continue

                intervals = [
                    (window_timestamps[index] - window_timestamps[index - 1]).total_seconds()
                    for index in range(1, len(window_timestamps))
                ]

                typical_interval, deviation = self._interval_deviation(
                    intervals
                )

                if deviation is None or deviation > maximum_deviation:
                    continue

                source_ip, destination_ip, destination_port, protocol, process_name = flow_key

                findings.append({
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["name"],
                    "threat_category": "suspicious_beaconing",
                    "severity": rule["severity"],
                    "classification": "suspicious",
                    "recommended_action": "review",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "destination_port": destination_port,
                    "protocol": protocol,
                    "process_name": process_name,
                    "connection_count": len(window_timestamps),
                    "window_seconds": window_seconds,
                    "typical_interval_seconds": typical_interval,
                    "maximum_interval_deviation_percent": round(deviation, 2),
                    "evidence": [
                        "Repeated established outbound connections observed",
                        "Connection intervals show a regular pattern",
                        "Exact allowlist exceptions were excluded",
                    ],
                })

                break

        return findings

    def _detect_scanning(self, events):
        rule = self.behavior_rules.get("network_scanning")

        if rule is None:
            return []

        conditions = rule["conditions"]["behavior"]
        window_seconds = conditions["window_seconds"]
        minimum_ports = conditions.get("min_unique_ports")
        minimum_destinations = conditions.get("min_unique_destinations")

        grouped_events = defaultdict(list)

        for event in events:
            if not self._is_outbound_scan_event(event):
                continue

            timestamp = self._parse_timestamp(event.get("timestamp"))

            if timestamp is None:
                continue

            if self.authorized_scanner.is_authorized(event):
                continue

            grouped_events[event["source_ip"]].append(
                (timestamp, event)
            )

        findings = []

        for source_ip, records in grouped_events.items():
            records.sort(key=lambda item: item[0])

            for start_index in range(len(records)):
                start_time = records[start_index][0]
                window_records = []

                for timestamp, event in records[start_index:]:
                    elapsed = (timestamp - start_time).total_seconds()

                    if elapsed > window_seconds:
                        break

                    window_records.append((timestamp, event))

                if not window_records:
                    continue

                unique_ports = {
                    event["destination_port"]
                    for _, event in window_records
                }

                unique_destinations = {
                    event["destination_ip"]
                    for _, event in window_records
                }

                port_threshold_met = (
                    minimum_ports is not None
                    and len(unique_ports) >= minimum_ports
                )

                destination_threshold_met = (
                    minimum_destinations is not None
                    and len(unique_destinations) >= minimum_destinations
                )

                if not (port_threshold_met or destination_threshold_met):
                    continue

                findings.append({
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["name"],
                    "threat_category": "network_scanning",
                    "severity": rule["severity"],
                    "classification": "suspicious",
                    "recommended_action": "review",
                    "source_ip": source_ip,
                    "event_count": len(window_records),
                    "unique_destination_ports": sorted(unique_ports),
                    "unique_destination_count": len(unique_destinations),
                    "window_seconds": window_seconds,
                    "port_threshold_met": port_threshold_met,
                    "destination_threshold_met": destination_threshold_met,
                    "evidence": [
                        "Multiple outbound connection attempts or connections observed",
                        "Unique destination thresholds exceeded within the configured window",
                        "Events matching active scanner authorizations were excluded",
                    ],
                })

                break

        return findings

    def analyze(self, events):
        if not isinstance(events, list):
            raise NetworkBehaviorAnalyzerError(
                "Events must be provided as a list"
            )

        if any(not isinstance(event, dict) for event in events):
            raise NetworkBehaviorAnalyzerError(
                "Every network event must be a dictionary"
            )

        findings = []
        findings.extend(self._detect_beaconing(events))
        findings.extend(self._detect_scanning(events))

        return {
            "findings": findings,
            "analyzed_events": len(events),
            "enabled_behavior_rules": sorted(
                self.behavior_rules.keys()
            ),
            "analysis_status": "completed",
        }
