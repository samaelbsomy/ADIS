import ipaddress


class AuthorizedScanner:

    def __init__(self, authorizations):
        if not isinstance(authorizations, list):
            raise ValueError(
                "Authorizations must be provided as a list"
            )

        self.authorizations = []

        for authorization in authorizations:
            if not isinstance(authorization, dict):
                raise ValueError(
                    "Each authorization must be a dictionary"
                )

            self.authorizations.append(authorization)

    @staticmethod
    def _normalize_ip(value):
        try:
            return ipaddress.ip_address(value)
        except (ValueError, TypeError):
            return None

    def _matches(self, event, authorization):
        source_ip = self._normalize_ip(
            event.get("source_ip")
        )

        authorized_source_ip = self._normalize_ip(
            authorization.get("source_ip")
        )

        destination_ip = self._normalize_ip(
            event.get("destination_ip")
        )

        if (
            source_ip is None
            or authorized_source_ip is None
            or destination_ip is None
        ):
            return False

        if source_ip != authorized_source_ip:
            return False

        if event.get("process_name") != authorization.get(
            "process_name"
        ):
            return False

        if event.get("protocol") not in authorization.get(
            "protocols", []
        ):
            return False

        for cidr in authorization.get("destination_cidrs", []):
            try:
                network = ipaddress.ip_network(
                    cidr,
                    strict=True
                )
            except (ValueError, TypeError):
                continue

            if destination_ip.version != network.version:
                continue

            if destination_ip in network:
                return True

        return False

    def is_authorized(self, event):
        if not isinstance(event, dict):
            raise ValueError(
                "Network event must be a dictionary"
            )

        for authorization in self.authorizations:
            if authorization.get("status") != "active":
                continue

            if self._matches(event, authorization):
                return True

        return False

    def get_matching_authorization(self, event):
        if not isinstance(event, dict):
            raise ValueError(
                "Network event must be a dictionary"
            )

        for authorization in self.authorizations:
            if authorization.get("status") != "active":
                continue

            if self._matches(event, authorization):
                return authorization

        return None
