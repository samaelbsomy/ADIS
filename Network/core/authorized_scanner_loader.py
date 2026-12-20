import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


class AuthorizedScannerLoadError(Exception):
    """Raised when authorized scanner records cannot be loaded safely."""


class AuthorizedScannerLoader:

    def __init__(self, project_root=None):
        self.project_root = Path(
            project_root or Path(__file__).resolve().parents[1]
        )

        self.data_path = (
            self.project_root / "data" / "reference"
            / "authorized_scanners.json"
        )
        self.schema_path = (
            self.project_root / "schemas"
            / "authorized_scanners.schema.json"
        )

    @staticmethod
    def _parse_datetime(value):
        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise AuthorizedScannerLoadError(
                f"Invalid authorization datetime: {value}"
            ) from exc

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise AuthorizedScannerLoadError(
                "Authorization datetimes must include a timezone"
            )

        return parsed.astimezone(timezone.utc)

    def _validate_authorization(self, authorization):
        try:
            ipaddress.ip_address(authorization["source_ip"])

            for cidr in authorization["destination_cidrs"]:
                ipaddress.ip_network(cidr, strict=True)

            valid_from = self._parse_datetime(
                authorization["valid_from"]
            )
            valid_until = self._parse_datetime(
                authorization["valid_until"]
            )

            if valid_until <= valid_from:
                raise AuthorizedScannerLoadError(
                    "valid_until must be later than valid_from"
                )

        except (ValueError, KeyError, TypeError) as exc:
            raise AuthorizedScannerLoadError(
                f"Invalid authorization "
                f"{authorization.get('authorization_id', '<unknown>')}: {exc}"
            ) from exc

    def load_all(self, now=None):
        try:
            schema = json.loads(
                self.schema_path.read_text(encoding="utf-8")
            )
            data = json.loads(
                self.data_path.read_text(encoding="utf-8")
            )
        except FileNotFoundError as exc:
            raise AuthorizedScannerLoadError(
                f"Required file not found: {exc.filename}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise AuthorizedScannerLoadError(
                f"Invalid JSON: {exc}"
            ) from exc

        try:
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(
                schema,
                format_checker=FormatChecker()
            )
            errors = list(validator.iter_errors(data))
        except Exception as exc:
            raise AuthorizedScannerLoadError(
                f"Schema validation could not be completed: {exc}"
            ) from exc

        if errors:
            details = "; ".join(
                error.message for error in errors
            )
            raise AuthorizedScannerLoadError(
                f"Authorization data failed schema validation: {details}"
            )

        authorizations = data["authorizations"]
        seen_ids = set()

        for authorization in authorizations:
            authorization_id = authorization["authorization_id"]

            if authorization_id in seen_ids:
                raise AuthorizedScannerLoadError(
                    f"Duplicate authorization ID: {authorization_id}"
                )

            seen_ids.add(authorization_id)
            self._validate_authorization(authorization)

        current_time = now or datetime.now(timezone.utc)

        if current_time.tzinfo is None or current_time.utcoffset() is None:
            raise AuthorizedScannerLoadError(
                "Current time must include a timezone"
            )

        current_time = current_time.astimezone(timezone.utc)

        active_authorizations = []

        for authorization in authorizations:
            if authorization["status"] != "active":
                continue

            valid_from = self._parse_datetime(
                authorization["valid_from"]
            )
            valid_until = self._parse_datetime(
                authorization["valid_until"]
            )

            if valid_from <= current_time < valid_until:
                active_authorizations.append(authorization)

        return active_authorizations
