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

## Linux live collectors

`collectors/linux_live_collector.py` appends the existing OS telemetry to the
same unified JSONL stream. It can follow Auditd records for process execution,
privilege changes, and process lifecycle; follow `/var/log/auth.log` for
authentication; watch configured directories for file and persistence changes;
and optionally read passive conntrack flow events.

Install the Auditd rules persistently on an x86_64 Linux host:

```bash
sudo apt-get install -y auditd conntrack
sudo install -m 0640 deploy/audit/adis.rules /etc/audit/rules.d/60-adis.rules
sudo augenrules --load
sudo auditctl -l | grep adis_
```

Run the collector in a terminal first to check permissions and available
sources:

```bash
python collectors/linux_live_collector.py \
  --output data/events/unified_events.jsonl \
  --audit-log /var/log/audit/audit.log \
  --auth-log /var/log/auth.log \
  --watch-path /etc/systemd/system \
  --watch-path /etc/cron.d \
  --watch-path /etc/profile.d \
  --watch-path /home/your-user/.ssh \
  --network
```

`--network` needs the `conntrack` utility and `CAP_NET_ADMIN`; conntrack is
passive telemetry here. The shipped collector service has that one capability
and does not enable Task 01 enforcement. The service watches system-wide
configuration directories. Add home-directory watch paths only in a local
systemd override that also changes `ProtectHome` to `read-only`, after
reviewing access and privacy needs. The Auditd log and
auth log must be readable by the `adis` account (the unit includes groups
`adm` and `systemd-journal`). If `/var/log/auth.log` is missing, the collector
follows journald JSON records and passes auth-relevant messages through the
same authentication parser.

For a host checkout at `/opt/adis`, install and start both units:

```bash
sudo install -d -o adis -g adis /var/lib/adis/events
sudo install -m 0644 deploy/adis-collector.service /etc/systemd/system/
sudo install -m 0644 deploy/adis-layer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now adis-collector.service adis-layer.service
sudo journalctl -u adis-collector.service -u adis-layer.service -f
```

Filesystem events in persistence locations are recorded with
`authorized: null` until the site defines an authorization policy. ADIS does
not treat an unknown change as malicious or automatically block it. Review
and configure the existing persistence authorization policy before expecting
these records to become confirmed findings.

## ThreatFox intelligence refresh

Task 02 includes an optional ThreatFox importer. ThreatFox currently requires
an Auth-Key in the `Auth-Key` HTTP header, and limits recent IOC queries to 1–7
days. Use the [official ThreatFox API documentation](https://threatfox.abuse.ch/api/)
to obtain a key. The importer handles only exact IP and domain IOCs supported
by ADIS; it excludes URLs and IP/port indicators that ADIS cannot represent
without widening the match.

Imported indicators are always disabled and pending. They do not affect
detection or enforcement until a reviewer validates and enables them through
Task 02. The key is read from `THREATFOX_AUTH_KEY` and never stored in SQLite
or in the repository. A scheduled systemd service and timer are provided:

```bash
sudo install -d -o root -g adis -m 0750 /etc/adis
sudo install -o root -g adis -m 0640 deploy/threatfox.env.example /etc/adis/threatfox.env
sudoedit /etc/adis/threatfox.env
sudo install -m 0644 deploy/adis-threatfox-refresh.service /etc/systemd/system/
sudo install -m 0644 deploy/adis-threatfox-refresh.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now adis-threatfox-refresh.timer
sudo systemctl start adis-threatfox-refresh.service
sudo journalctl -u adis-threatfox-refresh.service -n 30
```

Replace the example key before enabling the timer. Commercial or for-profit
use may require a commercial subscription under ThreatFox's published terms.
The refresh unit allows its service account to initialize the Task 02 data,
backup, and log directories while keeping the rest of `/opt/adis` read-only.
The imported database itself is stored under `/var/lib/adis` and shared with
the unified layer service.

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
