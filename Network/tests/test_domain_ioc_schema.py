import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "domain_ioc.schema.json"
DATA_PATH = ROOT / "data" / "reference" / "malicious_domains.json"


def load_validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    data = json.loads(DATA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    return validator, data


def run_tests():
    validator, data = load_validator()

    cases = [
        ("Valid domain", "safe.example.test", "domain", True),
        ("IP instead of domain", "192.0.2.10", "domain", False),
        ("URL instead of domain", "https://example.test", "domain", False),
        ("Domain with spaces", "bad domain.test", "domain", False),
        ("Label exceeds 63 chars", "a" * 64 + ".test", "domain", False),
        ("Missing TLD", "example", "domain", False),
        ("Empty domain", "", "domain", False),
        ("Invalid indicator type", "example.test", "ipv4", False),
    ]

    passed = 0
    failed = 0

    print("===== DOMAIN IOC SCHEMA TESTS =====")

    for name, value, indicator_type, expected in cases:
        test_data = copy.deepcopy(data)
        indicator = test_data["indicators"][0]

        indicator["value"] = value
        indicator["indicator_type"] = indicator_type

        actual = not list(validator.iter_errors(test_data))
        success = actual == expected

        print(f"{name}: {'PASS' if success else 'FAIL'}")

        if success:
            passed += 1
        else:
            failed += 1

    print("\n===== DOMAIN IOC REFERENCE INTEGRITY =====")

    indicators = data.get("indicators", [])
    indicator_ids = [
        item.get("indicator_id")
        for item in indicators
    ]

    unique_ids = (
        all(isinstance(item, str) and item.strip() for item in indicator_ids)
        and len(indicator_ids) == len(set(indicator_ids))
    )

    print(
        "Unique non-empty indicator IDs:",
        "PASS" if unique_ids else "FAIL"
    )

    if unique_ids:
        passed += 1
    else:
        failed += 1

    print("\n===== TEST SUMMARY =====")
    print(f"Passed: {passed}/{passed + failed}")
    print(f"Failed: {failed}/{passed + failed}")

    if failed == 0:
        print("ALL DOMAIN IOC TESTS PASSED")
    else:
        print("DOMAIN IOC TESTS FAILED")


if __name__ == "__main__":
    run_tests()
