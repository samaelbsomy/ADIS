# Unified ADIS Layer

ADIS has one shared entry point for the six known-threat detectors and the
Task 01–04 pipeline. Producers send JSONL event envelopes to `adis.py`.
ADIS routes each event to its detector, normalizes and correlates findings,
then passes the combined findings to prevention and verification.

```text
AI/team event producers
          |
          v
 one JSONL stream: {source, event}
          |
          v
 ADIS unified input router
          |
          +--> Process Execution
          +--> Privilege Escalation
          +--> Authentication Attacks
          +--> Network
          +--> Persistence
          +--> Suspicious File Activity
          |
          v
 Task 02 intelligence -> common findings -> Task 03 correlation
                                      |
                                      v
                             Task 01 prevention
                                      |
                                      v
                         Task 04 verification/recovery
```

## Input contract

Each non-empty JSONL line is one envelope:

```json
{"source":"network","event":{"event_id":"NET-1","timestamp":"2026-12-30T08:02:00Z","event_type":"connection","source_ip":"192.0.2.10","destination_ip":"203.0.113.20","protocol":"TCP","direction":"outbound"}}
```

Allowed `source` values are `process`, `privilege`, `lifecycle`,
`authentication`, `network`, `persistence`, and `file_activity`. `event` must
be an object in the source detector's existing format. The envelope is
specified in `schemas/adis_unified_event.schema.json`; detector-specific
fields remain documented by each detector's schema and README.

The sample file `examples/unified_events.jsonl` shows all seven source types.
Use it as a wiring example and replace the sample content with the team's
real events.

## Run the layer

```bash
python adis.py --events examples/unified_events.jsonl
```

Use `--threat-intel-db path/to/threat_intelligence.db` to select the Task 02
knowledge base. The pipeline stays in dry-run mode by default. On a Linux
host, `--enforce` allows the Task 01 policy to apply real actions.

Direct per-module CLI inputs remain available for existing workflows, but
cannot be mixed with `--events` in the same run.

## Shared outputs

- `data/reports/adis_unified_findings.jsonl`: all six detector findings.
- `data/reports/adis_normalized_findings.jsonl`: common cross-module finding shape.
- `data/reports/adis_incidents.json`: Task 03 correlated incidents.
- `data/reports/adis_enforcement_results.jsonl`: Task 01 output in the Task 04 contract.
- `data/reports/adis_enforcement_verifications.jsonl`: Task 04 verification results.
- `data/reports/adis_run_summary.json`: module states, counts, and output paths.

This contract lets another team add an event producer without importing or
calling the six detectors separately. Producers only need to emit the shared
envelope and obey the chosen source's event format.
