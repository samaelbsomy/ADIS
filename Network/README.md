# Network-Based Threat Detection

Part of the Security Immune System - Layer 1 (Known Threat).

## Overview

This module detects known malicious network indicators and suspicious
network behavior using structured rules, reference data, and event scenarios.

## Detection Capabilities

- Known malicious IP address detection.
- Known malicious domain detection.
- Suspicious network beaconing detection.
- Network scanning detection based on ports and destinations.
- Authorized scanner recognition.
- Allowlist-based suppression of approved network activity.

## Architecture

- `core/`: Network matching, behavioral analysis, rule loading,
  authorization, allowlist handling, and analysis engine.
- `data/reference/`: Malicious indicators, allowlists, and authorized scanners.
- `data/scenarios/`: Benign and malicious test scenarios.
- `rules/`: Network detection rules.
- `schemas/`: JSON schemas for events, rules, indicators, and authorization data.
- `tests/`: Unit, schema validation, and integration tests.
- `backups/`: Rule backup files.

## Requirements

- Python 3
- Dependencies listed in `requirements.txt`

Install dependencies:

    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

## Running Tests

Run the test suite from this directory:

    python -m unittest discover -s tests -v

## Response Policy

The analysis engine uses a manual-review-only response policy.
Automatic network blocking or containment is not enabled.

## Limitations

- This is a research and development prototype.
- Network indicators include synthetic test data.
- Detection depends on configured rules and available event data.
- Allowlist and authorized-scanner policies require further security review.
- Production readiness has not been established.

## Project Status

The module includes 8 test scenarios:
3 benign and 5 malicious.

The latest recorded automated test run completed with 131 passing tests.

## Documentation

See the source code, rules, schemas, and tests for implementation details.
