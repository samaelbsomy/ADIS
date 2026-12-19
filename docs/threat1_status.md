# Threat 1: Malicious Process Execution

## Objective
Detect suspicious Linux process execution.

## Telemetry
Validated collection source: Linux Auditd.

Collected information includes:
- Process ID (PID)
- Parent process ID (PPID)
- User ID (UID) and effective UID (EUID)
- Process name
- Executable path
- Execution arguments
- Execution status and exit code
- Event timestamp

BPFtrace tracepoint availability and basic attachment were tested
during earlier investigation. The final functional validation
documented in this project uses Auditd.

## Detection Rules
- PROC-001: Suspicious execution from temporary directories
- PROC-002: Remote payload download followed by shell execution
- PROC-003: Encoded payload decoding followed by execution
- PROC-004: Suspicious inline interpreter execution
- PROC-005: Risky permission and privilege operations

## Current Status

- Auditd execution event collection: Validated for the tested scenario
- Auditd record parsing: Validated
- Event normalization: Validated
- Process detection rules: 5 implemented
- Automated unit tests: 20/20 passed
- Initial controlled evaluation: Completed
- Final controlled evaluation: 100% metrics on 17 successful synthetic test events
- Robustness testing: Completed; 100% metrics on 13 successful synthetic test events
- End-to-end functional validation: Passed for the documented controlled scenario
- Representative real-world evaluation: Pending
- Persistent Auditd rule configuration: Pending

## Evaluation Notes

The detector was evaluated using two controlled synthetic datasets.
Both achieved 100% accuracy, precision, recall, specificity, and F1-score
after detector improvements.

These results apply only to the tested datasets and do not establish
production-level detection performance.

## Validation Report
See `docs/THREAT_1_VALIDATION.md`.
