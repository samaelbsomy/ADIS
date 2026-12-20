# Security Immune System
## Layer 1 - Known Threat Detection

A modular security research project for detecting known threat patterns.

## Completed Modules

| Module | Description | Status |
|---|---|---|
| Persistence | Detects suspicious persistence mechanisms. | Completed |
| Network | Detects malicious network indicators, beaconing, and scanning. | Completed |
| Suspicious File Activity | Detects suspicious operations involving sensitive files. | Completed |

## Project Structure

- Persistence/
- Network/
- Suspicious_File_Activity/

Each module has its own source code, rules, schemas, tests, and requirements.

## Requirements

- Python 3
- pip
- Linux environment recommended

## Installation

Choose a module and install its dependencies.

Example:

    cd Network
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

## Running Tests

From the selected module directory:

    python -m unittest discover -s tests -v

## Limitations

- This is a research and development prototype.
- The modules are not yet integrated into one engine.
- Network indicators include synthetic test data.
- Response actions require manual review.
- Production readiness has not been established.

## Project Status

3 of 6 planned Layer 1 modules are completed.
Integration is planned for a later stage.

## License

To be determined.
