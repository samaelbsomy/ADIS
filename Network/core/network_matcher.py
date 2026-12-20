import ipaddress


class NetworkMatcher:
    """Matches network events against enabled IOC-based rules."""

    IP_FIELDS = ("source_ip", "destination_ip")

    def __init__(self, rules, ioc_index):
        self.rules = rules
        self.ioc_index = ioc_index

    @staticmethod
    def _normalize_ip(value):
        try:
            return ipaddress.ip_address(value)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _normalize_domain(value):
        if not isinstance(value, str):
            return None

        return value.strip().rstrip(".").casefold()

    def _match_indicator(self, event, indicator):
        indicator_type = indicator["indicator_type"]
        indicator_value = indicator["value"]

        if indicator_type in ("ipv4", "ipv6"):
            expected_ip = self._normalize_ip(indicator_value)

            if expected_ip is None:
                return []

            matches = []

            for field in self.IP_FIELDS:
                event_ip = self._normalize_ip(event.get(field))

                if event_ip == expected_ip:
                    matches.append(field)

            return matches

        if indicator_type == "domain":
            expected_domain = self._normalize_domain(indicator_value)

            if expected_domain is None:
                return []

            event_domain = self._normalize_domain(event.get("domain"))

            if event_domain == expected_domain:
                return ["domain"]

        return []

    def match_event(self, event):
        if not isinstance(event, dict):
            raise ValueError("Network event must be a dictionary")

        matches = []

        for rule in self.rules:
            if not rule.get("enabled", False):
                continue

            if rule.get("status") != "active":
                continue

            indicator_ref = rule.get(
                "conditions", {}
            ).get("indicator_ref")

            if not indicator_ref:
                continue

            indicator_id = indicator_ref["indicator_id"]
            indicator = self.ioc_index.get(indicator_id)

            if not indicator or indicator.get("status") != "active":
                continue

            matched_fields = self._match_indicator(
                event,
                indicator,
            )

            for field in matched_fields:
                matches.append({
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["name"],
                    "threat_category": rule["threat_category"],
                    "severity": rule["severity"],
                    "indicator_id": indicator_id,
                    "indicator_value": indicator["value"],
                    "matched_field": field,
                    "confidence": indicator["confidence"],
                    "evidence": rule["evidence"],
                })

        return matches
