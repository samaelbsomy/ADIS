
import sqlite3

from threat_intelligence.database import Database
from threat_intelligence.ioc_manager import add_ioc
from threat_intelligence.rule_manager import add_rule


def main():

    db = Database()
    db.initialize()

    ioc_data = {
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.10",
        "source": "Manual Security Analysis",
        "confidence": 0.85
    }

    rule_data = {
        "rule": {
            "rule_id": "PROC-002",
            "rule_name": "Downloader Piped to Shell",
            "threat_category": "process_execution",
            "description": "Detect suspicious command patterns.",
            "severity": "high",
            "enabled": True,

            "detection": {
                "type": "command_pattern",

                "conditions": {
                    "download_tool": ["curl", "wget"],
                    "pipe_operator": "|",
                    "shell_interpreter": ["sh", "bash"]
                }
            },

            "response": {
                "action": "investigate"
            }
        },

        "module": "process",
        "source": "Existing ADIS Rules",
        "confidence": 0.85
    }

    # Add IOC

    try:

        ioc = add_ioc(db, ioc_data)

        print(f"IOC added: {ioc.id}")

    except (ValueError, sqlite3.IntegrityError) as error:

        print(f"IOC rejected: {error}")

    # Add Rule

    try:

        managed = add_rule(db, rule_data)

        print(f"Rule added: {managed.rule.rule_id}")

    except (ValueError, sqlite3.IntegrityError) as error:

        print(f"Rule rejected: {error}")


if __name__ == "__main__":
    main()
