# Security Immune System
## Layer 1 — Known Threat
## Suspicious File Activity — V1 Report

### 1. Component Overview

The Suspicious File Activity component detects known suspicious
operations affecting sensitive Linux files and directories.

The component is developed independently as part of Layer 1
(Known Threat). Integration with other components is outside
the scope of this version.

### 2. Detection Scope

Seven detection rules are implemented:

| Rule ID | Detection Category | Severity |
|---|---|---|
| FILE-001 | Sensitive File Modification | Critical |
| FILE-002 | Sensitive File Permission Change | Critical |
| FILE-003 | Sensitive File Deletion | Critical |
| FILE-004 | Suspicious File Replacement | Critical |
| FILE-005 | Sensitive Directory File Creation | High |
| FILE-006 | Sensitive File Ownership Change | Critical |
| FILE-007 | Sensitive Directory Symlink Manipulation | High |

All seven rules are enabled in version 1.0.0.

### 3. Reference Data and Scenarios

The reference catalog contains 10 sensitive file paths
or path entries, including exact paths and a directory prefix.

The scenario dataset contains:
- 3 benign scenarios.
- 7 malicious scenarios.
- 10 scenarios in total.

Benign examples include authorized administration,
package-management activity, and log rotation.

Malicious examples include unauthorized sensitive-file
modification, permission changes, ownership changes,
deletion, replacement, file creation, and symlink activity.

### 4. Architecture

The component includes:

- File Event Schema: validates event structure and fields.
- File Rule Schema: validates detection rule definitions.
- File Rule Loader: validates and loads enabled rules.
- File Matcher: matches events against detection conditions.
- Response Engine: converts findings into response actions.
- Backup Manager: creates, validates, and restores rule backups.

### 5. Detection and Response

The matcher evaluates file paths, event types, operations,
and authorization context.

Approved authorization values can suppress matching findings.
Unknown or missing authorization does not suppress detection.

The response engine supports:
- alert
- manual_review
- log_only

Sensitive-file findings are configured for manual review.
The response engine queues actions as pending; it does not
automatically block processes or modify system files.

### 6. Versioning and Rollback

Current rule version: 1.0.0

A validated backup was created at:

backups/file_rules_20261220_000151_932663.json

Backup validation result: PASS

The restore procedure validates the selected backup and
creates a safety backup of the current rules before replacing
the active rules file.

Rollback behavior was tested using temporary test files.
No restore was performed against the active project rules
during final verification.

### 7. Test Results

Full test suite:

- Total tests: 37
- Passed: 37
- Failed: 0
- Errors: 0

Coverage includes:
- Event schema validation.
- Rule schema and rule loading.
- File matching and authorization handling.
- Response engine behavior.
- Scenario regression.
- Backup creation and validation.
- Invalid backup rejection.
- Safe rollback and safety backup creation.

### 8. Current Limitations

- Authorization values are currently checked against a
  hardcoded prototype allowlist. This is not a cryptographically
  trusted authorization provider.
- Scenario data is curated and synthetic; it does not establish
  detection accuracy against all real-world attacks.
- The response policy queues manual-review actions and does
  not implement automatic containment.
- Integration with the other Security Immune System components
  has not yet been performed.

### 9. Release Status

Suspicious File Activity V1 has completed its planned
development, validation, regression testing, and backup
verification steps.

Rule version: 1.0.0
Full regression: 37/37 PASS
Backup validation: PASS
