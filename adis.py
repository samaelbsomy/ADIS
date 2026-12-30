import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from integration_adapters import (
    load_task2_knowledge,
    run_process_with_intelligence,
    run_file_activity_detector,
    run_network_detector,
    run_persistence_detector,
    run_task1_enforcement,
    run_task4_verification,
    ingest_unified_events,
)
from Task03_Cross_Module_Threat_Correlation.engine import (
    correlate_findings,
)
from Task03_Cross_Module_Threat_Correlation.event_loader import (
    get_referenced_events,
    load_event_index,
)
from Task03_Cross_Module_Threat_Correlation.normalizer import (
    normalize_finding,
)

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
    "network": None,
    "persistence": None,
    "file_activity": None,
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


def run_adis(inputs, threat_intel_db=None, enforcement_results=None,
             recovery_id=None, recovery_authorized=False, enforce=False):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    outputs = {
        "process_findings": REPORT_DIR / "adis_process_findings.jsonl",
        "privilege_findings": REPORT_DIR / "adis_privilege_findings.jsonl",
        "authentication_findings": REPORT_DIR / "adis_authentication_findings.jsonl",
        "network_findings": REPORT_DIR / "adis_network_findings.jsonl",
        "persistence_findings": REPORT_DIR / "adis_persistence_findings.jsonl",
        "file_activity_findings": REPORT_DIR / "adis_file_activity_findings.jsonl",
        "lineage": PROCESSED_DIR / "adis_process_lineage.json",
        "unified_findings": REPORT_DIR / "adis_unified_findings.jsonl",
        "normalized_findings": REPORT_DIR / "adis_normalized_findings.jsonl",
        "incidents": REPORT_DIR / "adis_incidents.json",
        "task4_verifications": REPORT_DIR / "adis_enforcement_verifications.jsonl",
        "task4_recoveries": REPORT_DIR / "adis_recovery_results.jsonl",
        "task1_log": REPORT_DIR / "adis_enforcement_log.jsonl",
        "task1_results": REPORT_DIR / "adis_enforcement_results.jsonl",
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

    intel_db_path = threat_intel_db or (
        BASE_DIR / "Task02_Threat_Intelligence" / "data" / "threat_intelligence.db"
    )
    try:
        threat_intel = load_task2_knowledge(intel_db_path)
        summary["modules"]["threat_intelligence"] = {
            "status": threat_intel["status"],
            "database": str(intel_db_path),
            "active_iocs": len(threat_intel["iocs"]),
            "active_process_rules": len(threat_intel["process_rules"]),
            "active_network_rules": len(threat_intel["network_rules"]),
            "active_persistence_rules": len(threat_intel["persistence_rules"]),
            "generated_at": threat_intel.get("generated_at"),
        }
    except Exception as error:
        threat_intel = {
            "status": "error",
            "iocs": [],
            "process_rules": [],
            "network_rules": [],
            "persistence_rules": [],
        }
        summary["modules"]["threat_intelligence"] = {
            "status": "error",
            "database": str(intel_db_path),
            "error": str(error),
        }

    module_findings = []
    module_output_files = {}

    modules = [
        (
            "process_execution",
            inputs["process"],
            outputs["process_findings"],
            lambda: run_process_with_intelligence(
                inputs["process"],
                outputs["process_findings"],
                run_process_detector,
                load_jsonl,
                threat_intel["iocs"],
                threat_intel["process_rules"],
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
        (
            "network",
            inputs.get("network"),
            outputs["network_findings"],
            lambda: run_network_detector(
                inputs["network"],
                outputs["network_findings"],
                load_jsonl,
                threat_intel["iocs"],
                threat_intel["network_rules"],
            ),
            "Network",
        ),
        (
            "persistence",
            inputs.get("persistence"),
            outputs["persistence_findings"],
            lambda: run_persistence_detector(
                inputs["persistence"],
                outputs["persistence_findings"],
                load_jsonl,
                threat_intel["persistence_rules"],
            ),
            "Persistence",
        ),
        (
            "suspicious_file_activity",
            inputs.get("file_activity"),
            outputs["file_activity_findings"],
            lambda: run_file_activity_detector(
                inputs["file_activity"],
                outputs["file_activity_findings"],
                load_jsonl,
                threat_intel["iocs"],
            ),
            "Suspicious File Activity",
        ),
    ]

    for name, input_path, output_path, runner, detector_name in modules:
        if input_path is None:
            summary["modules"][name] = {"status": "no_data", "findings": 0}
            continue

        try:
            if not input_path.exists():
                raise FileNotFoundError(str(input_path))

            result = runner()

            findings = collect_findings(output_path, detector_name)
            module_findings.extend(findings)
            module_output_files[name] = output_path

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

    try:
        event_files = [path for path in inputs.values() if path is not None]
        event_index = load_event_index(event_files)
        normalized_findings = []

        for module_name, findings_path in module_output_files.items():
            for finding in load_jsonl(findings_path):
                normalized_findings.append(normalize_finding(
                    finding,
                    source_module=module_name,
                    referenced_events=get_referenced_events(finding, event_index),
                ))

        with outputs["normalized_findings"].open("w", encoding="utf-8") as file:
            for finding in normalized_findings:
                file.write(json.dumps(finding, ensure_ascii=False) + "\n")

        incidents = correlate_findings(normalized_findings)
        with outputs["incidents"].open("w", encoding="utf-8") as file:
            json.dump(incidents, file, indent=4, ensure_ascii=False)

        summary["modules"]["cross_module_correlation"] = {
            "status": "ready" if normalized_findings else "no_data",
            "findings_normalized": len(normalized_findings),
            "incidents": len(incidents),
            "event_index": {
                "events": sum(len(events) for events in event_index.values()),
                "duplicate_events_skipped": event_index.duplicate_count,
                "conflicts": len(event_index.conflicts),
                "invalid_records_skipped": event_index.skipped_records,
            },
        }
        summary["total_incidents"] = len(incidents)

    except Exception as error:
        outputs["normalized_findings"].unlink(missing_ok=True)
        outputs["incidents"].unlink(missing_ok=True)
        summary["modules"]["cross_module_correlation"] = {
            "status": "error",
            "error": str(error),
        }
        summary["total_incidents"] = 0

    try:
        task1_result = run_task1_enforcement(
            module_findings,
            BASE_DIR / "Task01_Prevention_Enforcement" / "policies" / "default_policy.json",
            outputs["task1_log"],
            outputs["task1_results"],
            enforce=enforce,
        )
        summary["modules"]["prevention_enforcement"] = task1_result
        verification_input = outputs["task1_results"] if task1_result["enforcement_decisions"] else enforcement_results
        if enforcement_results and task1_result["enforcement_decisions"]:
            external_records = load_jsonl(enforcement_results)
            local_records = load_jsonl(outputs["task1_results"])
            merged_results = REPORT_DIR / "adis_all_enforcement_results.jsonl"
            with merged_results.open("w", encoding="utf-8") as stream:
                for record in local_records + external_records:
                    stream.write(json.dumps(record, ensure_ascii=False) + "\n")
            verification_input = merged_results
        task4_result = run_task4_verification(
            verification_input,
            outputs["task4_verifications"],
            outputs["task4_recoveries"],
            load_jsonl,
            recovery_id=recovery_id,
            recovery_authorized=recovery_authorized,
        )
        summary["modules"]["enforcement_verification_recovery"] = task4_result
        summary["total_verifications"] = task4_result.get("verifications", 0)
        summary["total_recoveries"] = task4_result.get("recoveries", 0)
    except Exception as error:
        outputs["task1_results"].unlink(missing_ok=True)
        outputs["task4_verifications"].unlink(missing_ok=True)
        outputs["task4_recoveries"].unlink(missing_ok=True)
        summary["modules"]["prevention_enforcement"] = {
            "status": "error",
            "error": str(error),
        }
        summary["modules"]["enforcement_verification_recovery"] = {
            "status": "error",
            "error": str(error),
        }
        summary["total_verifications"] = 0
        summary["total_recoveries"] = 0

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
            "Network",
            "Persistence",
            "Suspicious File Activity",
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


def watch_unified_event_file(event_path, threat_intel_db=None,
                             enforcement_results=None, enforce=False,
                             interval=1.0):
    """Re-run the integrated layer whenever an append-only event stream changes."""
    event_path = Path(event_path)
    ingest_dir = PROCESSED_DIR / "unified_ingest"
    last_signature = None
    while True:
        try:
            file_stat = event_path.stat()
            signature = (file_stat.st_mtime_ns, file_stat.st_size)
        except FileNotFoundError:
            time.sleep(interval)
            continue

        if signature != last_signature:
            try:
                inputs = ingest_unified_events(
                    event_path,
                    ingest_dir,
                    ignore_incomplete_final_line=True,
                )
                summary = run_adis(
                    inputs,
                    threat_intel_db=threat_intel_db,
                    enforcement_results=enforcement_results,
                    enforce=enforce,
                )
                print(json.dumps(summary, ensure_ascii=False), flush=True)
            except (OSError, ValueError) as error:
                print(json.dumps({
                    "system": "ADIS",
                    "status": "input_error",
                    "input_file": str(event_path),
                    "error": str(error),
                }, ensure_ascii=False), flush=True)
            last_signature = signature
        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(
        description="ADIS Central Offline Integration Runner"
    )

    parser.add_argument("--events", type=Path,
                        help="One JSONL stream of {source, event} envelopes for the whole ADIS layer.")
    parser.add_argument("--watch-events", type=Path,
                        help="Keep running and reprocess an append-only unified JSONL stream on changes.")
    parser.add_argument("--watch-interval", type=float, default=1.0,
                        help="Polling interval for --watch-events in seconds (default: 1).")

    parser.add_argument("--process", type=Path)

    parser.add_argument(
        "--privilege",
        type=Path,
    )

    parser.add_argument(
        "--lifecycle",
        type=Path,
    )

    parser.add_argument(
        "--authentication",
        type=Path,
    )

    parser.add_argument("--network", type=Path)
    parser.add_argument("--persistence", type=Path)
    parser.add_argument("--file-activity", type=Path)
    parser.add_argument(
        "--threat-intel-db",
        type=Path,
        default=BASE_DIR / "Task02_Threat_Intelligence" / "data" / "threat_intelligence.db",
    )
    parser.add_argument("--enforcement-results", type=Path)
    parser.add_argument("--enforce", action="store_true", help="Apply real Task 01 actions; default is dry-run.")
    parser.add_argument("--recover-enforcement-id")
    parser.add_argument("--authorize-recovery", action="store_true")

    args = parser.parse_args()
    if args.authorize_recovery and not args.recover_enforcement_id:
        parser.error("--authorize-recovery requires --recover-enforcement-id")

    direct_inputs = {
        "process": args.process,
        "privilege": args.privilege,
        "lifecycle": args.lifecycle,
        "authentication": args.authentication,
        "network": args.network,
        "persistence": args.persistence,
        "file_activity": args.file_activity,
    }
    if args.watch_interval <= 0 or args.watch_interval > 60:
        parser.error("--watch-interval must be greater than 0 and at most 60 seconds")
    if args.events and args.watch_events:
        parser.error("--events and --watch-events cannot be combined")
    if args.watch_events and args.recover_enforcement_id:
        parser.error("Recovery is a one-shot operation and cannot be used with --watch-events")
    if (args.events or args.watch_events) and any(path is not None for path in direct_inputs.values()):
        parser.error("--events cannot be combined with per-module input options")
    if args.watch_events:
        watch_unified_event_file(
            args.watch_events,
            threat_intel_db=args.threat_intel_db,
            enforcement_results=args.enforcement_results,
            enforce=args.enforce,
            interval=args.watch_interval,
        )
        return
    if args.events:
        try:
            inputs = ingest_unified_events(
                args.events,
                PROCESSED_DIR / "unified_ingest",
            )
        except (OSError, ValueError) as error:
            parser.error(str(error))
    else:
        inputs = {
            name: path if path is not None else DEFAULT_INPUTS.get(name)
            for name, path in direct_inputs.items()
        }

    result = run_adis(
        inputs,
        threat_intel_db=args.threat_intel_db,
        enforcement_results=args.enforcement_results,
        recovery_id=args.recover_enforcement_id,
        recovery_authorized=args.authorize_recovery,
        enforce=args.enforce,
    )
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
