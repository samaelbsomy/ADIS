import ipaddress


class NetworkAllowlist:

    MATCH_FIELDS = (
        "source_ip",
        "destination_ip",
        "destination_port",
        "protocol",
        "process_name",
    )

    def __init__(self, exceptions):
        if not isinstance(exceptions, list):
            raise ValueError("Allowlist exceptions must be a list")

        self.exceptions = []

        for exception in exceptions:
            if not isinstance(exception, dict):
                raise ValueError("Each allowlist exception must be a dictionary")

            self.exceptions.append(exception)

    @staticmethod
    def _normalize_ip(value):
        try:
            return ipaddress.ip_address(value)
        except (ValueError, TypeError):
            return None

    def _matches(self, event, exception):
        for field in self.MATCH_FIELDS:
            event_value = event.get(field)
            exception_value = exception.get(field)

            if field in ("source_ip", "destination_ip"):
                event_ip = self._normalize_ip(event_value)
                exception_ip = self._normalize_ip(exception_value)

                if event_ip is None or exception_ip is None:
                    return False

                if event_ip != exception_ip:
                    return False

            elif event_value != exception_value:
                return False

        return True

    def is_allowed(self, event):
        if not isinstance(event, dict):
            raise ValueError("Network event must be a dictionary")

        for exception in self.exceptions:
            if exception.get("status") != "active":
                continue

            if self._matches(event, exception):
                return True

        return False

    def get_matching_exception(self, event):
        if not isinstance(event, dict):
            raise ValueError("Network event must be a dictionary")

        for exception in self.exceptions:
            if exception.get("status") != "active":
                continue

            if self._matches(event, exception):
                return exception

        return None
