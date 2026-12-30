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

For a continuously appended producer stream, run:

```bash
python adis.py --watch-events /var/lib/adis/events/unified_events.jsonl
```

The watcher waits for the file, skips a partially written last line, and
reprocesses the complete stream when it changes. Keep this file append-only
and rotate it only when the producer is stopped. `deploy/adis-layer.service`
provides a dry-run-by-default systemd unit. It expects ADIS installed at
`/opt/adis` and the event file under `/var/lib/adis/events/`.

On Debian/Ubuntu, one possible setup is:

```bash
sudo useradd --system --home /var/lib/adis --shell /usr/sbin/nologin adis
sudo install -d -o adis -g adis /var/lib/adis/events
sudo install -d -o adis -g adis /opt/adis/data/processed /opt/adis/data/reports
sudo install -m 0644 deploy/adis-layer.service /etc/systemd/system/adis-layer.service
sudo systemctl daemon-reload
sudo systemctl enable --now adis-layer.service
sudo journalctl -u adis-layer.service -f
```

The producer must grant the `adis` service account read access to its stream.
The unit does not request root or Linux capabilities, so it remains in
dry-run mode. Do not add `--enforce` to this service until a Linux operator
reviews the policy and grants only the capabilities required by the chosen
actions.

Direct per-module CLI inputs remain available for existing workflows, but
cannot be mixed with `--events` in the same run.
Recovery is intentionally a one-shot operation and is not available in watch
mode.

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
