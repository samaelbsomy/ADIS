
from threat_intelligence.database import Database

from threat_intelligence.ioc_manager import (
    get_ioc,
    list_iocs
)

from threat_intelligence.rule_manager import (
    get_rule,
    list_rules
)


def main():

    db = Database()
    db.initialize()

    print("\n=== ALL IOCs ===")

    for ioc in list_iocs(db):

        print(ioc.model_dump_json(indent=4))

    print("\n=== IP IOCs ONLY ===")

    for ioc in list_iocs(db, "ip"):

        print(ioc.value)

    print("\n=== ALL RULES ===")

    for rule in list_rules(db):

        print(rule.model_dump_json(indent=4))

    print("\n=== SEARCH FOR PROC-002 ===")

    rule = get_rule(db, "PROC-002")

    if rule is not None:

        print(rule.model_dump_json(indent=4))

    else:

        print("Rule not found")


if __name__ == "__main__":
    main()
