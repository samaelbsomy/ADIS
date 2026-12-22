# Suspicious File Activity Detection

Part of the Security Immune System - Layer 1 (Known Threat).

## Overview

This module detects suspicious file operations involving configured
sensitive paths using structured detection rules and event analysis.

## Detection Capabilities

- Detection of suspicious file operations.
- Monitoring logic for configured sensitive paths.
- Rule-based event matching.
- File event and rule schema validation.
- Backup management for detection rules.
- Response decisions for detected findings.

## Architecture

- `core/`: File matching, rule loading, and backup management.
- `data/reference/`: Sensitive path reference data.
- `rules/`: File activity detection rules.
- `schemas/`: JSON schemas for file events and detection rules.
- `response/`: Response decision engine.
- `tests/`: Unit, schema validation, response, and regression tests.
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

Detected findings are handled through the response engine.
Review the implementation and test cases for the supported response actions.

## Limitations

- This is a research and development prototype.
- Detection depends on configured rules and sensitive path definitions.
- Sensitive path configuration requires further security review.
- Production readiness has not been established.

## Documentation

See `KNOWN_THREAT_FILE_ACTIVITY_V1_REPORT.md` for the module report.
