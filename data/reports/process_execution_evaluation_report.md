# ADIS – Process Execution Detector Evaluation Report

## 1. Overview

This report documents the evaluation and robustness testing of the ADIS Process Execution Detector.

The detector analyzes process execution events and identifies potentially suspicious behavior using five detection rules:

| Rule ID | Detection Rule | Purpose |
|---|---|---|
| PROC-001 | Writable temporary path execution | Detects execution from commonly writable temporary directories. |
| PROC-002 | Download-and-execute pipeline | Detects downloaded content piped directly into a shell. |
| PROC-003 | Base64-to-shell execution | Detects Base64-decoded content piped into a shell. |
| PROC-004 | Dynamic code execution | Detects suspicious dynamic execution primitives in inline interpreter commands. |
| PROC-005 | Dangerous permission modification | Detects potentially dangerous permission or capability changes. |

## 2. Initial Evaluation

The first evaluation used a controlled dataset containing 18 process execution events.

One event was unsuccessful and was skipped by the detector. Therefore, 17 successful events were included in the evaluation.

### Initial Results

| Metric | Result |
|---|---:|
| True Positives (TP) | 5 |
| False Positives (FP) | 3 |
| False Negatives (FN) | 2 |
| True Negatives (TN) | 7 |
| Accuracy | 70.59% |
| Precision | 62.50% |
| Recall | 71.43% |
| Specificity | 70.00% |
| F1-Score | 66.67% |

### Issues Identified

The initial evaluation revealed three main weaknesses:

1. **False Positives:** The detector incorrectly identified suspicious command patterns appearing inside harmless printed text.
2. **False Negatives:** Some download-and-execute and Base64-to-shell commands using absolute shell paths were not detected.
3. **Command Context:** Some rules relied too heavily on matching text patterns without sufficiently validating the actual command being executed.

## 3. Detector Improvements

The detector was updated to address the identified weaknesses.

### PROC-002 – Download-and-Execute Pipeline
- Added support for absolute shell paths.
- Added command parsing to distinguish inline interpreter code from actual shell pipelines.
- Reduced false positives caused by suspicious-looking text inside Python commands.

### PROC-003 – Base64-to-Shell Execution
- Improved shell-path matching to support absolute paths such as `/usr/bin/bash`.

### PROC-004 – Dynamic Code Execution
- Introduced Python AST-based inspection for inline Python commands.
- Distinguished actual dynamic execution calls from harmless strings containing similar text.

### PROC-005 – Dangerous Permission Modification
- Added command parsing to verify that permission-changing utilities are actually being executed.
- Added support for commands wrapped inside shell execution using `bash -c`.

## 4. Final Initial Evaluation

After the improvements, the detector was evaluated again using the original dataset.

### Results

| Metric | Result |
|---|---:|
| True Positives (TP) | 7 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| True Negatives (TN) | 10 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| Specificity | 100% |
| F1-Score | 100% |

All seven expected malicious events were detected, and no false positives were observed among the ten benign events.

## 5. Robustness Testing

A separate robustness dataset containing 14 events was created to test additional command variations and edge cases.

One unsuccessful event was skipped, leaving 13 successful events for evaluation.

The robustness dataset included:
- Different shell names and absolute shell paths.
- Download commands using `curl` and `wget`.
- Base64 decoding followed by shell execution.
- Inline Python dynamic execution.
- Harmless printed strings containing suspicious-looking commands.
- Permission modification commands executed directly and through `bash -c`.
- Benign commands that should not trigger alerts.

### Issues Found During Robustness Testing

The first robustness run identified two remaining weaknesses:

- R009: A harmless Python print statement containing `curl | bash` triggered a false positive.
- R010: A dangerous `chmod` command executed through `bash -c` was not detected.

Both issues were addressed by improving command parsing and execution-context validation.

### Final Robustness Results

| Metric | Result |
|---|---:|
| True Positives (TP) | 8 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| True Negatives (TN) | 5 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| Specificity | 100% |
| F1-Score | 100% |

All eight expected malicious events were detected, while all five successful benign events remained undetected.

## 6. Overall Conclusion

The evaluation process helped identify and correct weaknesses in the Process Execution Detector.

The initial evaluation exposed false positives and false negatives. Subsequent improvements introduced better command parsing, shell-path handling, and context-aware inspection.

The final detector successfully passed both the original evaluation and the separate robustness test.

**Important limitation:** The reported 100% results apply only to the small, controlled synthetic datasets used in these tests. They do not establish 100% detection accuracy in real-world environments. Further testing with larger, diverse, and real-world datasets is required.

## 7. Evaluation Artifacts

| Artifact | Path |
|---|---|
| Original evaluation dataset | `tests/process_detector_evaluation.jsonl` |
| Baseline findings | `data/reports/process_evaluation_baseline.jsonl` |
| Final original evaluation findings | `data/reports/process_evaluation_final.jsonl` |
| Robustness dataset | `tests/process_detector_robustness.jsonl` |
| Final robustness findings | `data/reports/process_robustness_findings_v2.jsonl` |
