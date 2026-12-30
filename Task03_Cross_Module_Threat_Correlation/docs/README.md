# ADIS Cross-Module Threat Correlation Engine

## 1. Purpose

The engine analyzes findings from independent ADIS detection modules.
It identifies related suspicious activities using shared identifiers
and configurable time windows, then creates higher-level incidents.

## 2. Architecture

- `normalizer.py`: Normalizes detector findings.
- `event_loader.py`: Loads events and handles duplicate event IDs.
- `correlation_rules.py`: Loads correlation rules.
- `engine.py`: Detects relationships between findings.
- `incident_builder.py`: Builds incidents with evidence.

## 3. Data Flow

1. Load detector findings and referenced events.
2. Normalize findings into a common structure.
3. Remove duplicate findings using finding IDs.
4. Evaluate configured correlation rules.
5. Group findings sharing a field within a time window.
6. Check the minimum finding count and distinct source modules.
7. Generate incidents containing linked findings and evidence.

## 4. Correlation Rules

Rules are defined in `rules/correlation_rules.json`.

| Rule | Correlation Field | Time Window |
|---|---|---:|
| CORR-001 | process.pid | 300 seconds |
| CORR-002 | identity.uid | 600 seconds |
| CORR-003 | network.source_ip | 300 seconds |

All current rules require findings from at least two distinct source modules.

## 7. Test Coverage

The tests cover:

- Related findings from the same process.
- Unrelated processes.
- Duplicate findings.
- Missing correlation fields.
- Findings outside the time window.
- Findings sharing the same user.
- Incident evidence and linked finding IDs.

## 8. Current Limitations

- Correlation currently uses one shared field per rule.
- Process lineage is not yet used as a correlation condition.
- PID reuse is not independently resolved.
- Hostname and richer network context are not currently used.
- Missing identifiers prevent correlation.
- Actual detector reports may not contain enough shared identifiers or overlapping timestamps to produce incidents.

A zero-incident result is valid when no findings satisfy the configured conditions.

## 9. Integration Status

The central `adis.py` runner now normalizes findings from the six Layer 1
detectors and runs this correlation engine. Findings are enriched from their
referenced input events when a shared identifier is missing from detector
evidence. The runner writes normalized findings, incidents, and correlation
counts to `data/reports/`.

The three modules added on the `main` branch accept event JSONL inputs via
`--network`, `--persistence`, and `--file-activity`. Their runtime monitors
and response engines are not started by the offline runner.

## 6. Running Tests

Activate the project virtual environment and run `python3 -m pytest -q Task03_Cross_Module_Threat_Correlation/tests` from the repository root.
