# Persistence Mechanisms Detection

Part of the Security Immune System - Layer 1 (Known Threat).

## Overview

This module detects known suspicious persistence mechanisms on Linux
systems using structured detection rules, event monitoring, and
analysis components.

## Detection Coverage

- Systemd service creation and modification
- Systemd timer creation
- Cron job modification
- Shell startup file modification
- SSH authorized key additions

## Architecture

- `core/`: Rule validation, matching, authorization, and analysis logic.
- `monitor/`: File-system monitoring and event processing.
- `rules/`: Detection rules, schemas, authorization policies, and threat data.
- `response/`: Response decision engine.
- `tests/`: Unit, authorization, monitoring, and end-to-end tests.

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

The response engine uses manual review and queues findings for review.
Automatic containment is not enabled.

## Limitations

- This is a research and development prototype.
- Detection depends on the configured rules and monitored paths.
- Authorization policies require further security review.
- Production readiness has not been established.

## Documentation

See `KNOWN_THREAT_V1_REPORT.md` for the module report.
