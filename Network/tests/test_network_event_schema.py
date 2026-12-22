import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "network_event.schema.json"


def load_validator():
    schema = json.loads(
        SCHEMA_PATH.read_text(encoding="utf-8")
    )

    Draft202012Validator.check_schema(schema)

    return Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )


def run_tests():
    validator = load_validator()

    passed = 0
    failed = 0

    def check(name, event, expected_valid):
        nonlocal passed, failed

        actual_valid = validator.is_valid(event)
        success = actual_valid == expected_valid

        print(f"{name}: {'PASS' if success else 'FAIL'}")

        if success:
            passed += 1
        else:
            failed += 1

    base = {
        "event_id": "NET-TEST-001",
        "timestamp": "2026-12-07T01:00:00Z",
        "event_type": "connection",
        "protocol": "TCP",
        "direction": "outbound",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20"
    }

    print("\n===== NEGATIVE VALIDATION =====")

    negative_cases = {
        "Invalid protocol": {
            **base, "protocol": "UNKNOWN_PROTOCOL"
        },
        "Invalid destination port": {
            **base, "destination_port": 70000
        },
        "Invalid timestamp": {
            **base, "timestamp": "not-a-date"
        },
        "Invalid event type": {
            **base, "event_type": "malicious_magic"
        },
        "Invalid source IP": {
            **base, "source_ip": "999.999.999.999"
        },
        "Unexpected field": {
            **base, "random_field": "unexpected"
        },
        "Missing event ID": {
            key: value for key, value in base.items()
            if key != "event_id"
        }
    }

    for name, event in negative_cases.items():
        check(name, event, False)

    print("\n===== EVENT TYPE VALIDATION =====")

    event_base = {
        "event_id": "NET-TEST-002",
        "timestamp": "2026-12-07T01:00:00Z",
        "protocol": "TCP",
        "direction": "outbound"
    }

    event_cases = {
        "connection valid": (
            {
                **event_base,
                "event_type": "connection",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20"
            },
            True
        ),
        "connection missing destination": (
            {
                **event_base,
                "event_type": "connection",
                "source_ip": "192.0.2.10"
            },
            False
        ),
        "dns_query valid": (
            {
                **event_base,
                "event_type": "dns_query",
                "domain": "example.test"
            },
            True
        ),
        "dns_query missing domain": (
            {
                **event_base,
                "event_type": "dns_query"
            },
            False
        ),
        "connection_attempt valid": (
            {
                **event_base,
                "event_type": "connection_attempt",
                "destination_ip": "203.0.113.10",
                "destination_port": 443
            },
            True
        ),
        "connection_attempt missing port": (
            {
                **event_base,
                "event_type": "connection_attempt",
                "destination_ip": "203.0.113.10"
            },
            False
        ),
        "connection_summary valid": (
            {
                **event_base,
                "event_type": "connection_summary",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "bytes_sent": 1200,
                "bytes_received": 4500,
                "duration_seconds": 12.5
            },
            True
        ),
        "connection_summary missing statistics": (
            {
                **event_base,
                "event_type": "connection_summary",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20"
            },
            False
        )
    }

    for name, (event, expected) in event_cases.items():
        check(name, event, expected)

    print("\n===== BOUNDARY VALIDATION =====")

    boundary_cases = {
        "Valid IPv4": ({"source_ip": "192.0.2.1"}, True),
        "Valid IPv6": ({"source_ip": "2001:db8::1"}, True),
        "Invalid IPv4": ({"source_ip": "300.1.1.1"}, False),
        "Invalid IPv6": ({"source_ip": "2001:xyz::1"}, False),
        "Port zero": ({"destination_port": 0}, True),
        "Port maximum": ({"destination_port": 65535}, True),
        "Port above maximum": ({"destination_port": 65536}, False),
        "Negative port": ({"destination_port": -1}, False),
        "Negative bytes": ({"bytes_sent": -1}, False),
        "Negative duration": ({"duration_seconds": -0.5}, False),
        "Empty event ID": ({"event_id": ""}, False),
        "Empty process name": ({"process_name": ""}, False),
        "String instead of port": ({"destination_port": "443"}, False),
        "Float instead of bytes": ({"bytes_sent": 10.5}, False)
    }

    for name, (changes, expected) in boundary_cases.items():
        event = {**base, **changes}
        check(name, event, expected)

    total = passed + failed

    print("\n===== TEST SUMMARY =====")
    print(f"Passed: {passed}/{total}")
    print(f"Failed: {failed}/{total}")

    if failed == 0:
        print("ALL NETWORK EVENT SCHEMA TESTS PASSED")
    else:
        print("NETWORK EVENT SCHEMA TESTS FAILED")


if __name__ == "__main__":
    run_tests()
