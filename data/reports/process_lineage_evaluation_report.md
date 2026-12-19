# ADIS Process Lineage Evaluation Report

## 1. Objective

The Process Lineage module reconstructs task creation relationships and associates process execution and privilege events with observed tasks.

It provides contextual evidence for other ADIS security modules. It is a correlation component, not an independent threat detector.

## 2. Architecture

The module consumes three normalized telemetry sources:

- Process execution events.
- Privilege-related events.
- Process lifecycle events.

The builder performs the following operations:

1. Validates lifecycle events.
2. Creates task records for successful creation events.
3. Resolves creator task references when possible.
4. Associates process execution events with previously observed tasks.
5. Associates privilege events with previously observed tasks.
6. Checks identity compatibility using AUID and session ID.
7. Validates process parent relationships when sufficient evidence exists.
8. Preserves events without a matching lifecycle record as observed tasks.

## 3. Task Classification

The module distinguishes three creation types:

### Process

A new process creation event.

The creator is represented through:

- parent_task_id
- parent_pid

Process execution events can be checked against the expected parent PID when available.

### Thread

A thread creation event identified through clone flags containing CLONE_THREAD.

The creator is represented through:

- creator_task_id
- creator_tid

Thread relationships use the relationship type thread_creator.

Threads are not assigned a process parent relationship based solely on the creator TID. PPID comparison is not used as proof of thread creation ancestry.

### Unknown

A successful lifecycle event whose creation type cannot be reliably determined.

The module preserves the event without assuming that it represents either a process or a thread.

## 4. Identity and Event Association

Task association uses:

- PID/TID.
- Event timestamp.
- Audit login UID (AUID), when available.
- Audit session ID, when available.

Unset identity values are normalized as unknown rather than treated as valid identities.

When both sides contain known identity values, incompatible identities prevent association.

Process parent validation is applied only to tasks classified as processes.

Thread association uses identity compatibility without treating PPID as the thread creator.

Events without a matching lifecycle task are preserved under observed_without_creation_event.

## 5. Real Auditd Evaluation

The evaluation used synchronized telemetry collected from the same Auditd raw capture.

Input files:

- data/processed/process_events_sync_test.jsonl
- data/processed/privilege_events_sync_test.jsonl
- data/processed/lifecycle_events_sync_test.jsonl

Collected normalized events:

| Event Source | Events |
|---|---:|
| Process execution | 74 |
| Privilege | 304 |
| Lifecycle | 172 |

### Lifecycle Classification

| Creation Type | Events |
|---|---:|
| Process | 75 |
| Thread | 38 |
| Unknown | 59 |
| Total | 172 |

All 38 thread events contained CLONE_THREAD in their parsed clone flags.

The observed thread creator TIDs were:

| Creator TID | Threads |
|---|---:|
| 4837 | 20 |
| 13567 | 9 |
| 4078 | 9 |
| Total | 38 |

### Lineage Builder Results

| Metric | Result |
|---|---:|
| Total tasks | 184 |
| Creation relationships | 172 |
| Process events associated | 74 |
| Privilege events associated | 304 |

Task classification in the generated output:

| Task Type | Count |
|---|---:|
| Process | 75 |
| Thread | 38 |
| Unknown | 71 |

The 71 unknown tasks consist of:

- 59 lifecycle-observed tasks with unknown creation type.
- 12 observed tasks without a matching lifecycle creation event.

### Process Event Association

| Association Status | Count |
|---|---:|
| Lifecycle identity and parent match | 65 |
| Observed without lifecycle match | 9 |
| Total | 74 |

### Privilege Event Association

| Association Status | Count |
|---|---:|
| Lifecycle identity and parent match | 294 |
| Observed without lifecycle match | 10 |
| Total | 304 |

### Relationship Integrity

| Check | Result |
|---|---:|
| Missing creator references | 0 |
| Threads incorrectly assigned a process parent | 0 |
| Threads without a creator reference | 0 |

All 38 creator references pointed to observed task records. Their original lifecycle creation events were not present in the collected sample.

## 6. Automated Testing

The full project test suite completed successfully:

- Process Lineage tests: 15 passed.
- Full project test suite: 101 passed.

The tests cover process association, multiple executions within one task, privilege association, PID reuse, failed lifecycle events, identity mismatches, session mismatches, thread relationships, and unknown creation types.

## 7. Limitations

1. The current telemetry does not provide a reliable TGID field for reconstructing complete thread-group membership.
2. Some creator tasks existed before the collection window, so their creation events were unavailable.
3. clone3 events remain unknown when the clone arguments structure does not expose its flags through the collected Auditd records.
4. Events without lifecycle matches are preserved, but their creation ancestry cannot be reconstructed from this dataset.
5. PID reuse and incomplete identity information require careful interpretation when associating events.
6. The evaluation represents one real Auditd collection sample and does not establish complete coverage of all Linux process and thread behavior.

## 8. Conclusion

The Process Lineage Builder successfully processed the synchronized Auditd dataset and preserved all 74 process execution events, 304 privilege events, and 172 lifecycle events.

The implementation distinguishes process creation, thread creation, and unknown creation types. It also maintains separate creator references for threads instead of incorrectly treating thread creators as process parents.

The module passed all 15 dedicated tests and the complete 101-test project suite.

The results demonstrate successful implementation and validation on the collected dataset. They do not establish complete process-tree reconstruction or universal detection effectiveness.

## 9. Evaluation Artifact

Generated output:

data/processed/process_lineage_sync_test_v4.json
