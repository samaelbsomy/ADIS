import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from modules.process_execution.detector import (
    process_file as run_process_detector,
)

from modules.privilege_escalation.engine import (
    process_file as run_privilege_engine,
)

from modules.authentication_attacks.detector import (
    process_file as run_authentication_detector,
)

from modules.process_lineage.builder import (
    process_files as run_process_lineage,
)


BASE_DIR = Path(__file__).resolve().parent

DEFAULT_INPUTS = {
    "process": BASE_DIR / "data/processed/process_events_sync_test.jsonl",
    "privilege": BASE_DIR / "data/processed/privilege_events_sync_test.jsonl",
    "lifecycle": BASE_DIR / "data/processed/lifecycle_events_sync_test.jsonl",
    "authentication": BASE_DIR / "data/processed/authentication_events.jsonl",
}

REPORT_DIR = BASE_DIR / "data/reports"
PROCESSED_DIR = BASE_DIR / "data/processed"


def load_jsonl(path):
    events = []

    with Path(path).open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(json.loads(line))

    return events


def count_jsonl(path):
    return len(load_jsonl(path))


def get_status(event_count):
    return "ready" if event_count > 0 else "no_data"


def collect_findings(path, detector_name):
    findings = []

    for finding in load_jsonl(path):
        finding = dict(finding)
        finding["detector"] = detector_name
        findings.append(finding)

    return findings


def run_adis(inputs):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    outputs = {
        "process_findings": REPORT_DIR / "adis_process_findings.jsonl",
        "privilege_findings": REPORT_DIR / "adis_privilege_findings.jsonl",
        "authentication_findings": REPORT_DIR / "adis_authentication_findings.jsonl",
        "lineage": PROCESSED_DIR / "adis_process_lineage.json",
        "unified_findings": REPORT_DIR / "adis_unified_findings.jsonl",
        "summary": REPORT_DIR / "adis_run_summary.json",
    }

    for output_path in outputs.values():
        output_path.unlink(missing_ok=True)

    summary = {
        "system": "ADIS",
        "run_mode": "offline",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "modules": {},
    }

    module_findings = []

    modules = [
        (
            "process_execution",
            inputs["process"],
            outputs["process_findings"],
            lambda: run_process_detector(
                inputs["process"],
                outputs["process_findings"],
            ),
            "Process Execution",
        ),
        (
            "privilege_escalation",
            inputs["privilege"],
            outputs["privilege_findings"],
            lambda: run_privilege_engine(
                inputs["privilege"],
                outputs["privilege_findings"],
                inputs["process"],
            ),
            "Privilege Escalation",
        ),
        (
            "authentication_attacks",
            inputs["authentication"],
            outputs["authentication_findings"],
            lambda: run_authentication_detector(
                inputs["authentication"],
                outputs["authentication_findings"],
            ),
            "Authentication Attacks",
        ),
    ]

    for name, input_path, output_path, runner, detector_name in modules:
        try:
            if not input_path.exists():
                raise FileNotFoundError(str(input_path))

            result = runner()

            findings = collect_findings(output_path, detector_name)
            module_findings.extend(findings)

            summary["modules"][name] = {
                "status": get_status(count_jsonl(input_path)),
                "input_file": str(input_path),
                "input_events": count_jsonl(input_path),
                "findings": len(findings),
                "details": result,
            }

        except Exception as error:
            output_path.unlink(missing_ok=True)
            summary["modules"][name] = {
                "status": "error",
                "input_file": str(input_path),
                "error": str(error),
            }

    try:
        required = (
            inputs["process"],
            inputs["privilege"],
            inputs["lifecycle"],
        )

        for path in required:
            if not path.exists():
                raise FileNotFoundError(str(path))

        lineage_result = run_process_lineage(
            inputs["process"],
            inputs["privilege"],
            inputs["lifecycle"],
            outputs["lineage"],
        )

        summary["modules"]["process_lineage"] = {
            "status": get_status(sum(count_jsonl(path) for path in required)),
            "input_events": {"process": count_jsonl(required[0]), "privilege": count_jsonl(required[1]), "lifecycle": count_jsonl(required[2])},
            "details": lineage_result,
        }

    except Exception as error:
        outputs["lineage"].unlink(missing_ok=True)
        summary["modules"]["process_lineage"] = {
            "status": "error",
            "error": str(error),
        }

    module_findings.sort(
        key=lambda finding: (
            finding.get("detector", ""),
            finding.get("rule_id", ""),
            finding.get("finding_id", ""),
        )
    )

    with outputs["unified_findings"].open(
        "w",
        encoding="utf-8",
    ) as file:
        for finding in module_findings:
            file.write(json.dumps(finding) + "\n")

    summary["total_findings"] = len(module_findings)
    summary["findings_by_detector"] = {
        detector: sum(
            finding.get("detector") == detector
            for finding in module_findings
        )
        for detector in (
            "Process Execution",
            "Privilege Escalation",
            "Authentication Attacks",
        )
    }

    summary["completed_at"] = datetime.now(timezone.utc).isoformat()

    summary["outputs"] = {
        name: str(path)
        for name, path in outputs.items()
    }

    with outputs["summary"].open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    return summary


def main():
    parser = argparse.ArgumentParser(
        description="ADIS Central Offline Integration Runner"
    )

    parser.add_argument(
        "--process",
        type=Path,
        default=DEFAULT_INPUTS["process"],
    )

    parser.add_argument(
        "--privilege",
        type=Path,
        default=DEFAULT_INPUTS["privilege"],
    )

    parser.add_argument(
        "--lifecycle",
        type=Path,
        default=DEFAULT_INPUTS["lifecycle"],
    )

    parser.add_argument(
        "--authentication",
        type=Path,
        default=DEFAULT_INPUTS["authentication"],
    )

    args = parser.parse_args()

    inputs = {
        "process": args.process,
        "privilege": args.privilege,
        "lifecycle": args.lifecycle,
        "authentication": args.authentication,
    }

    result = run_adis(inputs)
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
