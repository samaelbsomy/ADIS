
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

- Ubuntu deployment testing is pending.
- Process command-pattern rules are currently supported.
- Network and Persistence rule formats require team confirmation.
- Authentication and authorization must be integrated with the main ADIS system.
- Local backups and exported files require appropriate access controls.

## Team Collaboration

Each team member should work on a separate Git branch and submit a pull request before merging changes into the main branch.

## Project Status

Task 02 core implementation and integration interface are implemented. Full ADIS integration and deployment verification remain in progress.
