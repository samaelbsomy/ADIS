import json
import tempfile
from pathlib import Path
from jsonschema import Draft202012Validator

schema = json.load(open("rules/rule_schema.json"))
validator = Draft202012Validator(schema)

invalid_rule = {
    "rule_id": "BAD-ID",
    "name": "Invalid Test Rule",
    "version": "1.0",
    "category": "unknown",
    "enabled": True,
    "severity": "extreme",
    "description": "Invalid test",
    "conditions": {
        "event": "test",
        "authorized": False
    },
    "evidence": [],
    "decision": "alert",
    "response": "manual_review"
}

errors = list(validator.iter_errors(invalid_rule))

print("Invalid rule rejected:", bool(errors))
print("Validation errors:", len(errors))

assert errors, "Invalid rule was not rejected!"

print("TEST PASSED")
