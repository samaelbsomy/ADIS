
# ADIS – Threat Intelligence & Rule Management

## Overview

This repository contains Task 02 of the ADIS security project.

The module provides centralized management of Indicators of Compromise (IOCs) and detection rules, including validation, version control, secure activation, backup, recovery, and integration interfaces.

## Features

- IOC and Rule Management
- Pydantic Data Validation
- SQLite Database
- Duplicate Detection and Prevention
- Approval and Activation Lifecycle
- Version History and Rollback
- Database Backup and Recovery
- Audit Logging
- Active Threat Intelligence Export
- Automated Testing

## Technologies

- Python 3.12
- SQLite
- Pydantic
- Pytest
- Git and GitHub

## Project Structure

```text
ADIS/
├── threat_intelligence/
│   ├── config.py
│   ├── schemas.py
│   ├── database.py
│   ├── validator.py
│   ├── ioc_manager.py
│   ├── rule_manager.py
│   ├── lifecycle.py
│   ├── version_manager.py
│   ├── backup_manager.py
│   ├── audit_logger.py
│   └── integration.py
├── tests/
├── main.py
├── demo.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation on Ubuntu

Clone the repository:

```bash
git clone https://github.com/mah202303209/ADIS.git
cd ADIS
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Initialize the database:

```bash
python main.py
```

## Installation on Windows

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

## Running Automated Tests

```bash
python -m pytest -v
```

The test suite covers data validation, duplicate prevention, database integrity, lifecycle management, versioning, rollback, backup, audit logging, and integration.

## Knowledge Management Lifecycle

```text
Create IOC or Rule
        |
     Validate
        |
     Pending
        |
     Approve
        |
      Enable
        |
   Active Knowledge Base
```

Updated and restored records require approval before reactivation.

## Database Tables

| Table | Purpose |
|---|---|
| iocs | Stores threat indicators |
| rules | Stores managed detection rules |
| ioc_versions | Stores IOC version history |
| rule_versions | Stores rule version history |
| audit_logs | Records management operations |

## Integration Interface

Other ADIS modules can retrieve active threat intelligence using:

```python
from threat_intelligence.database import Database
from threat_intelligence.integration import (
    get_active_iocs,
    get_active_rules
)

db = Database()
db.initialize()

ips = get_active_iocs(db, "ip")
domains = get_active_iocs(db, "domain")
process_rules = get_active_rules(db, "process")
```

Only approved, enabled, and unexpired records are exported.

## Security Controls

- Input validation
- Parameterized SQL queries
- Duplicate prevention
- Transaction management
- Version conflict protection
- Reapproval after updates and rollback
- Database integrity checks
- Read-only integration queries
- Audit logging

## Current Limitations

- CI runs the repository tests on Ubuntu; deployment on the target monitoring
  host and real feed quality still require environment-specific validation.
- Process command-pattern, network behavior, and unauthorized persistence
  event rules are supported by the integrated runner.
- Authentication and authorization must be integrated with the main ADIS system.
- Local backups and exported files require appropriate access controls.

## Team Collaboration

Each team member should work on a separate Git branch and submit a pull request before merging changes into the main branch.

## ThreatFox import

The optional `threatfox_importer` fetches recent ThreatFox indicators and
stores supported exact IP and domain values as pending, disabled Task 02
records. It skips URLs, IP/port combinations, and other types that the ADIS
IOC schema cannot safely represent. Nothing imported by the feed becomes
active until a reviewer approves and enables it through the Task 02 lifecycle.

The official [ThreatFox Community API](https://threatfox.abuse.ch/api/)
requires an Auth-Key and limits `get_iocs` requests to 1–7 days. Keep the key
outside source control and pass it through the `THREATFOX_AUTH_KEY`
environment variable. A six-hour systemd timer and service are provided under
`deploy/`; see [`docs/UNIFIED_LAYER.md`](../docs/UNIFIED_LAYER.md#threatfox-intelligence-refresh)
for setup instructions.

For a one-time manual refresh from this directory, set the environment
variable and run:

```bash
python -m threat_intelligence.threatfox_importer --days 1
```

Use `--database /path/to/threat_intelligence.db` to select the database used
by the integrated ADIS layer.

## ADIS Runner Integration

The central runner reads this database through the read-only integration API.
It uses active, approved, valid, unexpired network IP/domain IOCs, process
command-pattern rules, network beaconing/scanning rules, and persistence event
rules. Process names, paths, and file hashes are matched against the
corresponding event fields by the runner.

Network behavior rules must use the bounded `network_behavior` contract for
beaconing or scanning. Persistence rules must match one supported event and
explicitly require `authorized: false`. Unsupported combinations are rejected
by the validator. If no database exists, detection continues with local rules
and the summary reports Task 02 as `no_data`.

## Project Status

Task 02 management and its read-only integration interface are implemented.
The supported active intelligence feeds and validated module-specific rules
are connected to the integrated ADIS runner.
