# Known Threat Layer – Version 1
## Persistence Mechanisms

**Status:** First Version – Implementation Complete  
**Test Result:** 24 Passed / 0 Failed  
**Detection Rules:** 9  
**Scope:** Linux Persistence Mechanisms

---

## 1. Scope

The first version of the Known Threat Layer focuses on detecting
suspicious Linux persistence mechanisms.

The implemented categories are:

1. Systemd Services
2. Cron Jobs
3. Shell Startup
4. SSH Authorized Keys
5. Systemd Timers

This version does not claim coverage of all Linux threats.

## 2. Detection Architecture

The implementation includes:

- Persistence File Monitor
- Path Classifier
- Authorization Engine
- Five Persistence Analyzers
- Detection Matcher
- Rule Schema Validation
- Rule Loading and Duplicate Detection
- Response Engine
- JSONL Event Logging

## 3. Detection Rules

The current rule set contains nine rules:

- PERSIST-101
- PERSIST-102
- PERSIST-103
- PERSIST-104
- PERSIST-105
- PERSIST-106
- PERSIST-107
- PERSIST-108
- PERSIST-109

Rules support structured conditions, severity, evidence,
decision, response policy, and enabled status.

## 4. Response Engine

The first version supports manual review.

The response engine translates supported `manual_review`
policies into `queue_for_manual_review` actions.

Generated actions are included in the persistence event
JSONL record with a pending status.

Unsupported response policies are handled safely.

No automatic deletion, quarantine, isolation, or modification
of system files is performed.

## 5. Authorization and Detection Decisions

The monitor distinguishes between:

- authorized
- unauthorized
- unknown authorization
- threat_detected
- unauthorized_review_required
- review_required
- unclassified

Detection matching is performed after the relevant analyzer
has produced its result.

## 6. Rule Updates and Rollback

The implementation includes a Rule Update Manager with
validation and rollback support.

Update and rollback behavior is covered by automated tests.

## 7. Automated Testing

Final full test suite:

- Total test modules: 24
- Passed: 24
- Failed: 0

All test modules passed in the final recorded test run.

Integration tests verify that PERSIST-107, PERSIST-108,
and PERSIST-109 generate the expected manual review actions.

## 8. Known Limitations

The following work remains outside the completed first-version
verification:

1. Systematic False Positive and False Negative measurement.
2. Expansion of benign and malicious reference scenarios.
3. Broader real-world validation across Linux distributions.
4. Additional threat categories beyond persistence mechanisms.
5. Automated remediation and containment are not implemented.

The current test results demonstrate that the implemented
test cases pass. They do not prove complete detection coverage
or zero false positives and false negatives.

## 9. Version 1 Completion Statement

Known Threat Layer – Persistence Mechanisms Version 1 has
completed its current implementation scope.

The implementation includes detection, authorization,
rule matching, manual-review response generation, event
logging, rule validation, updates, and rollback support.

The version is ready for baseline documentation and for
moving development focus to the next project layer, subject
to the limitations listed above.
