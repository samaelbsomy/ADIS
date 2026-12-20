import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "network_ioc.schema.json"
DATA_PATH = ROOT / "data" / "reference" / "malicious_ips.json"


def load_validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)

    return Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )


def run_tests():
    validator = load_validator()

    data = json.loads(DATA_PATH.read_text(encoding="utf-8"))

    cases = [
        ("Valid IOC reference", data, True),
    ]

    bad_ip = copy.deepcopy(data)
    bad_ip["indicators"][0]["value"] = "999.999.999.999"
    cases.append(("Invalid IPv4", bad_ip, False))

    wrong_type = copy.deepcopy(data)
    wrong_type["indicators"][0]["indicator_type"] = "ipv6"
    cases.append(("IPv4 declared as IPv6", wrong_type, False))

    bad_confidence = copy.deepcopy(data)
    bad_confidence["indicators"][0]["confidence"] = 150
    cases.append(("Confidence above 100", bad_confidence, False))

    bad_status = copy.deepcopy(data)
    bad_status["indicators"][0]["status"] = "unknown"
    cases.append(("Invalid status", bad_status, False))

    extra_field = copy.deepcopy(data)
    extra_field["indicators"][0]["random_field"] = "unexpected"
    cases.append(("Unexpected indicator field", extra_field, False))

    missing_field = copy.deepcopy(data)
    del missing_field["indicators"][0]["source"]
    cases.append(("Missing required source", missing_field, False))

    passed = 0
    failed = 0

    print("===== NETWORK IOC SCHEMA TESTS =====")

    for name, document, expected in cases:
        actual = validator.is_valid(document)
        success = actual == expected

        print(f"{name}: {'PASS' if success else 'FAIL'}")

        if success:
            passed += 1
        else:
            failed += 1
            for error in validator.iter_errors(document):
                print(f"  - {error.message}")

    print("\n===== IOC REFERENCE INTEGRITY =====")

    indicators = data.get("indicators", [])
    ids = [item.get("indicator_id") for item in indicators]

    unique_ids = (
        all(isinstance(value, str) and value for value in ids)
        and len(ids) == len(set(ids))
    )

    print(f"Unique non-empty indicator IDs: {'PASS' if unique_ids else 'FAIL'}")

    if unique_ids:
        passed += 1
    else:
        failed += 1

    total = passed + failed

    print("\n===== TEST SUMMARY =====")
    print(f"Passed: {passed}/{total}")
    print(f"Failed: {failed}/{total}")

    if failed == 0:
        print("ALL NETWORK IOC TESTS PASSED")
    else:
        print("NETWORK IOC TESTS FAILED")


if __name__ == "__main__":
    run_tests()
