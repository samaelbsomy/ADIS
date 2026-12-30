"""CLI: python -m adis_enforcement.cli --policy P --log L findings.json [--dry-run]"""
import argparse
import json
import sys

from .engine import EnforcementEngine
from .logging_ import EnforcementLog
from .policy import Policy, PolicyError


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ADIS Prevention & Enforcement Engine")
    ap.add_argument("findings", help="JSON file: a finding object or a list of findings ('-' for stdin)")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--log", default="enforcement.log.jsonl")
    ap.add_argument("--dry-run", action="store_true", help="evaluate only; apply nothing")
    a = ap.parse_args(argv)
    try:
        policy = Policy.load(a.policy)
    except (PolicyError, OSError) as e:
        print(f"policy error: {e}", file=sys.stderr)
        return 2
    if a.dry_run:
        policy.dry_run = True
    data = json.load(sys.stdin if a.findings == "-" else open(a.findings))
    findings = data if isinstance(data, list) else [data]
    results = EnforcementEngine(policy, EnforcementLog(a.log)).handle_many(findings)
    print(json.dumps([r.to_dict() for r in results], indent=2))
    return 1 if any(r.outcome == "failed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
