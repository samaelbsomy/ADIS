# Threat 1: Malicious Process Execution
## Functional Validation Report

### 1. Objective

Threat 1 aims to identify suspicious Linux process execution.
The detector analyzes process execution events and generates security
findings when an event matches one or more detection rules.

### 2. Data Collection

The validated collection path uses Linux Auditd.

Audit rules were configured to monitor:
- execve
- execveat
- 64-bit processes
- 32-bit processes

The rules use the key `adis_exec`.

The configured rules were added at runtime using auditctl.
They are not yet documented as persistent across system restarts.

Raw audit records are stored in:

`data/raw/auditd_exec_events.raw`

### 3. Event Parsing and Normalization

The parser:

- Groups related Auditd records into individual events.
- Extracts process information and execution arguments.
- Identifies successful and failed execution attempts.
- Converts the records into normalized JSONL events.

Parser implementation:

`collectors/auditd_parser.py`

Normalized output:

`data/processed/process_events_auditd.jsonl`

### 4. Detection Rules

The process detector is implemented in:

`modules/process_execution/detector.py`

The current rules are:

| Rule | Purpose |
|---|---|
| PROC-001 | Detect execution from commonly writable temporary locations. |
| PROC-002 | Detect downloader activity followed by shell execution. |
| PROC-003 | Detect encoded payload decoding followed by execution. |
| PROC-004 | Detect suspicious inline interpreter execution. |
| PROC-005 | Detect risky permission and privilege operations. |

These rules are heuristic indicators. A finding indicates suspicious
behavior and does not, by itself, prove that a process is malicious.

### 5. Functional Validation

A test script was created under `/tmp` and executed through Bash.

The resulting Auditd event was collected, parsed, normalized, and
analyzed by the process detector.

The parser reported:

- Events parsed: 281
- Successful events: 278
- Failed events: 3

The detector reported:

- Events read: 281
- Malformed lines: 0
- Unsuccessful events skipped: 3
- Findings: 1

The resulting finding was:

| Field | Result |
|---|---|
| Event ID | AUDIT-3705 |
| Detection rule | PROC-001 |
| Command | `/bin/bash /tmp/adis_test.sh` |

The detector correctly identified the script execution from `/tmp`.

A separate test verified that changing file permissions with
`chmod +x` on a file in `/tmp` does not, by itself, trigger PROC-001.

### 6. Automated Tests

The test suite was executed using:

`python3 -m unittest discover -s tests -v`

Results:

- Auditd parser tests: 6 passed
- Process detector tests: 14 passed
- Total: 20 passed
- Failures: 0

The process detector tests cover all five detection rules.
Each rule has a positive test and a negative test to check
that benign behavior is not incorrectly flagged.

These are automated unit tests. Real Auditd end-to-end
validation has currently been demonstrated for PROC-001 only.

### 7. Current Limitations

- The current validation covers a controlled test scenario, not every
  possible malicious execution technique.
- Detection rules are heuristic and may require further tuning.
- False-positive and false-negative rates have not yet been measured
  against a representative real-world dataset.
- Auditd rules were configured at runtime; persistence needs separate
  configuration and validation.
- The other ADIS threat modules have not been validated by this report.

### 8. Conclusion

Threat 1 has passed its current functional validation.

The collection, parsing, normalization, and process detection path
successfully processed real Auditd records and generated the expected
finding for the controlled temporary-script execution test.

This validates the current Threat 1 pipeline. It does not mean that
the complete ADIS system is finished or fully validated.
