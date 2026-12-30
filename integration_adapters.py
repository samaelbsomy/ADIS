"""Adapters for the three Layer 1 detectors added on the main branch."""

import contextlib
import hashlib
import importlib
import ipaddress
import io
import json
import re
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

UNIFIED_EVENT_SOURCES = (
    "process",
    "privilege",
    "lifecycle",
    "authentication",
    "network",
    "persistence",
    "file_activity",
)


def load_task2_knowledge(db_path):
    """Read active Task 02 records without initializing or changing its DB."""
    db_path = Path(db_path)
    empty = {
        "status": "no_data",
        "iocs": [],
        "process_rules": [],
        "network_rules": [],
        "persistence_rules": [],
    }
    if not db_path.is_file():
        return empty

    with isolated_core_import(
        BASE_DIR / "Task02_Threat_Intelligence",
        "threat_intelligence.integration",
    ) as integration_module:
        database = integration_module.Database(db_path)
        knowledge = integration_module.get_knowledge_base(database)

    metadata = knowledge.get("rule_metadata", {})
    grouped_rules = {
        "process": [],
        "network": [],
        "persistence": [],
    }
    for rule in knowledge.get("rules", []):
        rule_metadata = metadata.get(rule.get("rule_id"), {})
        module = rule_metadata.get("module")
        if module in grouped_rules:
            grouped_rules[module].append({
                **rule,
                "_source": rule_metadata.get("source"),
                "_confidence": rule_metadata.get("confidence"),
                "_version": rule_metadata.get("version"),
            })

    result = {
        "status": "ready" if knowledge.get("iocs") or any(grouped_rules.values()) else "no_data",
        "generated_at": knowledge.get("generated_at"),
        "iocs": knowledge.get("iocs", []),
        "process_rules": grouped_rules["process"],
        "network_rules": grouped_rules["network"],
        "persistence_rules": grouped_rules["persistence"],
    }
    return result


def add_process_intelligence_findings(events, findings, iocs, process_rules):
    """Apply approved Task 02 path/name/hash IOCs and command-pattern rules."""
    output = list(findings)
    present = {
        (str(item.get("rule_id")), str(item.get("event_reference")))
        for item in output
    }

    def add(rule_id, severity, confidence, reason, evidence, event_id, source):
        key = (str(rule_id), str(event_id))
        if key in present:
            return
        present.add(key)
        output.append({
            "finding_id": f"TI-{rule_id}-{event_id or 'unknown'}",
            "rule_id": rule_id,
            "severity": severity,
            "confidence": confidence,
            "reason": reason,
            "evidence": evidence,
            "event_reference": event_id,
            "threat_intelligence_source": source,
        })

    severity_for = lambda confidence: (
        "critical" if confidence >= 0.95 else
        "high" if confidence >= 0.80 else "medium"
    )

    for event in events:
        event_id = event.get("event_id")
        executable = str(event.get("executable") or event.get("filename") or "")
        process_name = str(
            event.get("process_name")
            or event.get("comm")
            or Path(executable).name
        ).casefold()
        executable_folded = executable.casefold()
        hashes = event.get("hashes") if isinstance(event.get("hashes"), dict) else {}
        event_hashes = {
            str(value).casefold()
            for value in (
                event.get("file_hash"), event.get("sha256"), hashes.get("sha256")
            )
            if value
        }

        for ioc in iocs:
            ioc_type = ioc.get("type")
            value = str(ioc.get("value", ""))
            value_folded = value.casefold()
            matched = False
            if ioc_type == "process_name":
                matched = process_name == value_folded or Path(executable).name.casefold() == value_folded
            elif ioc_type == "path":
                matched = executable_folded == value_folded or executable_folded.startswith(value_folded.rstrip("/") + "/")
            elif ioc_type == "file_hash":
                matched = value_folded in event_hashes

            if matched:
                confidence = float(ioc.get("confidence", 0.5))
                add(
                    f"TI-IOC-{ioc.get('id', 'UNKNOWN')}",
                    severity_for(confidence),
                    confidence,
                    f"Process matched approved threat intelligence IOC {ioc.get('id', 'UNKNOWN')}.",
                    {
                        **event,
                        "threat_intelligence_id": ioc.get("id"),
                        "threat_intelligence_type": ioc_type,
                        "threat_intelligence_value": value,
                    },
                    event_id,
                    ioc.get("source"),
                )

        command = event.get("command_line")
        if not command and isinstance(event.get("argv"), list):
            command = " ".join(str(item) for item in event["argv"])
        command = str(command or "")
        for rule in process_rules:
            if not rule.get("enabled") or rule.get("detection", {}).get("type") != "command_pattern":
                continue
            conditions = rule["detection"].get("conditions", {})
            download_tools = conditions.get("download_tool", [])
            shells = conditions.get("shell_interpreter", [])
            has_download_tool = any(
                re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(tool)}(?![A-Za-z0-9_.-])", command, re.IGNORECASE)
                for tool in download_tools
            )
            pipe_to_shell = any(
                re.search(rf"\|\s*(?:/[^\s]+/)?{re.escape(shell)}(?:\s|$)", command, re.IGNORECASE)
                for shell in shells
            )
            if has_download_tool and conditions.get("pipe_operator") == "|" and pipe_to_shell:
                confidence = float(rule.get("_confidence", 0.8))
                add(
                    rule.get("rule_id", "TI-RULE-UNKNOWN"),
                    rule.get("severity", "high"),
                    confidence,
                    rule.get("description") or rule.get("rule_name") or "Approved threat intelligence command rule matched.",
                    {
                        **event,
                        "threat_intelligence_rule": rule.get("rule_id"),
                        "threat_intelligence_source": rule.get("_source"),
                    },
                    event_id,
                    rule.get("_source"),
                )

    return output


def run_process_with_intelligence(input_path, output_path, run_detector,
                                  load_jsonl, iocs, process_rules):
    result = run_detector(input_path, output_path)
    findings = load_jsonl(output_path)
    events = []
    with Path(input_path).open("r", encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                events.append(event)

    enriched = add_process_intelligence_findings(
        events,
        findings,
        iocs,
        process_rules,
    )
    _write_findings(output_path, enriched)
    result["findings_count"] = len(enriched)
    result["threat_intelligence_findings"] = len(enriched) - len(findings)
    return result


@contextlib.contextmanager
def isolated_core_import(project_dir, module_name):
    """Load one legacy ``core`` package without reusing another module's core."""
    project_dir = str(Path(project_dir).resolve())
    previous_core = {
        name: module
        for name, module in sys.modules.items()
        if name == "core" or name.startswith("core.")
    }
    for name in previous_core:
        sys.modules.pop(name, None)

    sys.path.insert(0, project_dir)
    try:
        yield importlib.import_module(module_name)
    finally:
        for name in list(sys.modules):
            if name == "core" or name.startswith("core."):
                sys.modules.pop(name, None)
        sys.modules.update(previous_core)
        try:
            sys.path.remove(project_dir)
        except ValueError:
            pass


def _finding_id(module_name, finding, event_ids):
    rule_id = str(finding.get("rule_id", "UNKNOWN"))
    event_part = ",".join(sorted(str(value) for value in event_ids if value))
    if not event_part:
        serialized = json.dumps(finding, sort_keys=True, default=str)
        event_part = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
    return f"{module_name}:{rule_id}:{event_part}"


def _write_findings(path, findings):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        for finding in findings:
            output.write(json.dumps(finding, ensure_ascii=False) + "\n")


def ingest_unified_events(input_path, output_dir, ignore_incomplete_final_line=False):
    """Split one canonical event stream into the existing detector inputs."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        source: output_dir / f"{source}_events.jsonl"
        for source in UNIFIED_EVENT_SOURCES
    }
    streams = {source: path.open("w", encoding="utf-8") for source, path in paths.items()}
    try:
        with Path(input_path).open("r", encoding="utf-8") as source_file:
            lines = source_file.readlines()
            if (
                ignore_incomplete_final_line
                and lines
                and not lines[-1].endswith(("\n", "\r"))
            ):
                lines.pop()
            for line_number, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                try:
                    envelope = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Unified event line {line_number} is invalid JSON: {error}.") from error
                if not isinstance(envelope, dict):
                    raise ValueError(f"Unified event line {line_number} must be a JSON object.")
                source = envelope.get("source")
                event = envelope.get("event")
                if not isinstance(source, str) or source not in paths:
                    raise ValueError(
                        f"Unified event line {line_number} has unsupported source {source!r}; "
                        f"expected one of: {', '.join(UNIFIED_EVENT_SOURCES)}."
                    )
                if not isinstance(event, dict):
                    raise ValueError(f"Unified event line {line_number} needs an object in 'event'.")
                streams[source].write(json.dumps(event, ensure_ascii=False) + "\n")
    finally:
        for stream in streams.values():
            stream.close()
    return paths


def run_network_detector(input_path, output_path, load_jsonl, intel_iocs=None,
                         managed_rules=None):
    events = load_jsonl(input_path)
    with isolated_core_import(
        BASE_DIR / "Network",
        "core.network_analysis_engine",
    ) as network_module:
        default_loader = network_module.NetworkRuleLoader()
        rules, ioc_index = default_loader.load_all_with_iocs()
        behavior_rule_ids = {}
        for managed in managed_rules or []:
            detection = managed.get("detection", {})
            conditions = detection.get("conditions", {})
            category = conditions.get("behavior")
            if detection.get("type") != "network_behavior" or category not in {
                "suspicious_beaconing", "network_scanning"
            }:
                continue
            if category in behavior_rule_ids:
                raise ValueError(
                    f"Multiple active Task 02 rules target network behavior {category!r}."
                )
            behavior_rule_ids[category] = managed.get("rule_id", "TI-NETWORK-UNKNOWN")
            rules = [rule for rule in rules if rule.get("threat_category") != category]
            rules.append({
                "rule_id": behavior_rule_ids[category],
                "name": managed.get("rule_name") or category,
                "threat_category": category,
                "severity": managed.get("severity", "medium"),
                "enabled": True,
                "status": "active",
                "conditions": {"behavior": conditions},
                "evidence": [managed.get("description", "Task 02 managed network behavior rule matched.")],
                "_confidence": managed.get("_confidence"),
                "_source": managed.get("_source"),
            })
        active_indicator_ids = {
            rule.get("conditions", {}).get("indicator_ref", {}).get("indicator_id")
            for rule in rules
            if isinstance(rule.get("conditions"), dict)
            and isinstance(rule["conditions"].get("indicator_ref"), dict)
        }
        existing_values = {
            str(ioc_index[indicator_id].get("value", "")).casefold().rstrip(".")
            for indicator_id in active_indicator_ids
            if indicator_id in ioc_index
        }
        for ioc in intel_iocs or []:
            value = str(ioc.get("value", "")).strip()
            ioc_type = ioc.get("type")
            if not value or ioc_type not in {"ip", "domain"}:
                continue
            normalized = value.casefold().rstrip(".")
            if normalized in existing_values:
                continue
            if ioc_type == "ip":
                try:
                    parsed_ip = ipaddress.ip_address(value)
                except ValueError:
                    continue
                indicator_type = "ipv4" if parsed_ip.version == 4 else "ipv6"
                category = "malicious_ip"
            else:
                indicator_type = "domain"
                category = "malicious_domain"
            indicator_id = str(ioc.get("id", f"TI-{len(ioc_index) + 1}"))
            confidence = float(ioc.get("confidence", 0.5))
            severity = "critical" if confidence >= 0.95 else "high" if confidence >= 0.80 else "medium"
            ioc_index[indicator_id] = {
                "indicator_id": indicator_id,
                "indicator_type": indicator_type,
                "value": value,
                "confidence": confidence,
                "status": "active",
                "source": ioc.get("source"),
            }
            rules.append({
                "rule_id": f"TI-{indicator_id}",
                "name": f"Approved threat intelligence IOC {indicator_id}",
                "threat_category": category,
                "severity": severity,
                "enabled": True,
                "status": "active",
                "conditions": {"indicator_ref": {"indicator_id": indicator_id}},
                "evidence": [f"Matched approved IOC from {ioc.get('source', 'Task 02')}"],
            })
            existing_values.add(normalized)

        class MergedRuleLoader:
            def load_all_with_iocs(self):
                return rules, ioc_index

        result = network_module.NetworkAnalysisEngine(
            rule_loader=MergedRuleLoader()
        ).analyze(events)

    by_id = {
        str(event["event_id"]): event
        for event in events
        if event.get("event_id") is not None
    }
    findings = []
    for raw in result["findings"]:
        managed = next(
            (rule for rule in managed_rules or [] if rule.get("rule_id") == raw.get("rule_id")),
            {},
        )
        event_ids = []
        if raw.get("event_id") is not None:
            event_ids = [str(raw["event_id"])]
        else:
            for event in events:
                if raw.get("source_ip") and event.get("source_ip") != raw.get("source_ip"):
                    continue
                if raw.get("destination_ip") and event.get("destination_ip") != raw.get("destination_ip"):
                    continue
                if raw.get("destination_port") and event.get("destination_port") != raw.get("destination_port"):
                    continue
                event_id = event.get("event_id")
                if event_id is not None:
                    event_ids.append(str(event_id))

        evidence = raw.get("evidence")
        if isinstance(evidence, dict):
            evidence = dict(evidence)
        else:
            evidence = {"indicators": evidence} if evidence is not None else {}
        for field in (
            "source_ip", "destination_ip", "destination_port",
            "protocol", "process_name", "indicator_id", "indicator_value",
        ):
            if raw.get(field) is not None:
                evidence[field] = raw[field]
        if event_ids:
            evidence["referenced_events"] = [by_id[item] for item in event_ids if item in by_id]

        timestamp = raw.get("timestamp")
        if timestamp is None:
            timestamps = [
                by_id[item].get("timestamp")
                for item in event_ids
                if item in by_id and by_id[item].get("timestamp") is not None
            ]
            timestamp = min(timestamps) if timestamps else None

        findings.append({
            "finding_id": _finding_id("network", raw, event_ids),
            "rule_id": raw.get("rule_id", "NET-UNKNOWN"),
            "severity": raw.get("severity", "unknown"),
            "confidence": raw.get("confidence", managed.get("_confidence")),
            "reason": raw.get("rule_name") or raw.get("threat_category") or "Network threat detected",
            "timestamp": timestamp,
            "event_references": event_ids,
            "evidence": evidence,
            "details": raw,
        })

    _write_findings(output_path, findings)
    return {
        "events_processed": len(events),
        "findings_detected": len(findings),
        "ioc_findings": result["ioc_findings_count"],
        "behavior_findings": result["behavior_findings_count"],
        "response_policy": result["response_policy"],
        "output_file": str(output_path),
    }


def _persistence_event(event):
    matcher_event = event.get("matcher_event") or event.get("event")
    analysis_field = {
        "systemd_service": "systemd_analysis",
        "systemd": "systemd_analysis",
        "cron": "cron_analysis",
        "shell_startup": "shell_startup_analysis",
        "ssh_keys": "ssh_analysis",
        "systemd_timer": "timer_analysis",
    }.get(event.get("category"))
    analysis = event.get("analysis")
    if analysis is None and analysis_field:
        analysis = event.get(analysis_field)

    normalized = {
        "event": matcher_event,
        "authorized": event.get("authorized"),
        "category": event.get("category"),
        "path": event.get("path"),
        "analysis": analysis,
    }
    return normalized


def run_persistence_detector(input_path, output_path, load_jsonl,
                             managed_rules=None):
    events = load_jsonl(input_path)
    with isolated_core_import(
        BASE_DIR / "Persistence",
        "core.matcher",
    ) as persistence_module:
        with contextlib.redirect_stdout(io.StringIO()):
            matcher = persistence_module.DetectionMatcher()
            for managed in managed_rules or []:
                detection = managed.get("detection", {})
                if detection.get("type") != "persistence_event":
                    continue
                matcher.rules.append({
                    "rule_id": managed.get("rule_id", "TI-PERSISTENCE-UNKNOWN"),
                    "name": managed.get("rule_name") or "Task 02 managed persistence rule",
                    "severity": managed.get("severity", "medium"),
                    "category": detection.get("conditions", {}).get("category"),
                    "conditions": detection.get("conditions", {}),
                    "decision": "alert",
                    "response": "manual_review",
                    "evidence": [managed.get("description", "Task 02 managed persistence rule matched.")],
                    "_confidence": managed.get("_confidence"),
                    "_source": managed.get("_source"),
                })
            findings = []
            for index, event in enumerate(events, start=1):
                matches = event.get("matches")
                matches = list(matches) if isinstance(matches, list) else []
                known_rule_ids = {
                    item.get("rule_id") for item in matches if isinstance(item, dict)
                }
                matches.extend(
                    item for item in matcher.match_event(_persistence_event(event))
                    if item.get("rule_id") not in known_rule_ids
                )
                event_id = event.get("event_id") or f"persistence-event-{index}"
                for raw in matches:
                    findings.append({
                        "finding_id": _finding_id("persistence", raw, [event_id]),
                        "rule_id": raw.get("rule_id", "PERSIST-UNKNOWN"),
                        "severity": raw.get("severity", "unknown"),
                        "confidence": raw.get("_confidence", raw.get("confidence")),
                        "reason": raw.get("name") or raw.get("rule_name") or "Persistence threat detected",
                        "timestamp": event.get("timestamp"),
                        "event_reference": str(event_id),
                        "evidence": {
                            "path": event.get("path"),
                            "category": event.get("category"),
                            "authorized": event.get("authorized"),
                            "pid": event.get("pid", event.get("process_pid")),
                            "uid": event.get("uid", event.get("user_id")),
                            "username": event.get("username", event.get("user_name")),
                            "analysis": _persistence_event(event).get("analysis"),
                            "rule_evidence": raw.get("evidence"),
                            "threat_intelligence_source": raw.get("_source"),
                        },
                        "details": raw,
                    })

    _write_findings(output_path, findings)
    return {
        "events_processed": len(events),
        "findings_detected": len(findings),
        "rules_loaded": len(matcher.rules),
        "output_file": str(output_path),
    }


def run_file_activity_detector(input_path, output_path, load_jsonl, intel_iocs=None):
    events = load_jsonl(input_path)
    project_dir = BASE_DIR / "Suspicious_File_Activity"
    with isolated_core_import(project_dir, "core.file_rule_loader") as loader_module:
        rules = loader_module.FileRuleLoader(
            rules_path=project_dir / "rules" / "file_rules.json",
            schema_path=project_dir / "schemas" / "file_rule.schema.json",
        ).load_all()
    with isolated_core_import(project_dir, "core.file_matcher") as matcher_module:
        matcher = matcher_module.FileMatcher(rules)
        findings = []
        for index, event in enumerate(events, start=1):
            context = event.get("context") or {}
            for raw in matcher.match_event(event, context):
                event_id = str(raw.get("event_id", event.get("event_id", f"file-event-{index}")))
                evidence = dict(event)
                evidence["authorization"] = raw.get("authorization")
                evidence["authorization_status"] = raw.get("authorization_status")
                evidence["missing_evidence"] = raw.get("missing_evidence", [])
                findings.append({
                    "finding_id": _finding_id("suspicious_file_activity", raw, [event_id]),
                    "rule_id": raw.get("rule_id", "FILE-UNKNOWN"),
                    "severity": raw.get("severity", "unknown"),
                    "confidence": 0.9 if raw.get("evidence_complete") else 0.65,
                    "reason": raw.get("rule_name") or "Suspicious file activity detected",
                    "timestamp": event.get("timestamp"),
                    "event_reference": event_id,
                    "evidence": evidence,
                    "details": raw,
                })

            file_path = str(event.get("file_path", "")).casefold()
            event_hashes = {
                str(event.get(field, "")).casefold()
                for field in ("old_hash", "new_hash", "file_hash", "sha256")
                if event.get(field)
            }
            for ioc in intel_iocs or []:
                ioc_type = ioc.get("type")
                value = str(ioc.get("value", "")).casefold()
                matched = (
                    ioc_type == "path"
                    and value
                    and (file_path == value or file_path.startswith(value.rstrip("/") + "/"))
                ) or (ioc_type == "file_hash" and value in event_hashes)
                if not matched:
                    continue
                event_id = str(event.get("event_id", f"file-event-{index}"))
                confidence = float(ioc.get("confidence", 0.5))
                severity = "critical" if confidence >= 0.95 else "high" if confidence >= 0.80 else "medium"
                finding = {
                    "rule_id": f"TI-IOC-{ioc.get('id', 'UNKNOWN')}",
                    "rule_name": "Approved threat intelligence file IOC",
                    "severity": severity,
                    "event_id": event_id,
                    "file_path": event.get("file_path"),
                    "authorization": context.get("authorization"),
                    "authorization_status": "threat_intelligence_match",
                    "missing_evidence": [],
                    "evidence_complete": True,
                    "response": "manual_review",
                }
                evidence = dict(event)
                evidence.update({
                    "threat_intelligence_id": ioc.get("id"),
                    "threat_intelligence_type": ioc_type,
                    "threat_intelligence_value": ioc.get("value"),
                    "threat_intelligence_source": ioc.get("source"),
                })
                findings.append({
                    "finding_id": _finding_id("suspicious_file_activity", finding, [event_id]),
                    "rule_id": finding["rule_id"],
                    "severity": severity,
                    "confidence": confidence,
                    "reason": "File activity matched an approved threat intelligence IOC.",
                    "timestamp": event.get("timestamp"),
                    "event_reference": event_id,
                    "evidence": evidence,
                    "details": finding,
                })

    _write_findings(output_path, findings)
    return {
        "events_processed": len(events),
        "findings_detected": len(findings),
        "rules_loaded": len(rules),
        "output_file": str(output_path),
    }


def run_task4_verification(input_path, verification_path, recovery_path,
                           load_jsonl, recovery_id=None,
                           recovery_authorized=False):
    if input_path is None:
        if recovery_id is not None:
            raise ValueError("Recovery requires --enforcement-results.")
        return {"status": "no_data", "verifications": 0, "recoveries": 0}

    enforcements = load_jsonl(input_path)
    required_fields = {
        "finding_id", "enforcement_id", "action", "outcome", "target", "details"
    }
    for index, enforcement in enumerate(enforcements, start=1):
        if not isinstance(enforcement, dict):
            raise ValueError(f"Enforcement record {index} must be a JSON object.")
        missing = required_fields - set(enforcement)
        if missing:
            raise ValueError(
                f"Enforcement record {index} is missing: {', '.join(sorted(missing))}."
            )
        if not isinstance(enforcement["target"], dict) or not isinstance(enforcement["details"], dict):
            raise ValueError(f"Enforcement record {index} target and details must be objects.")

    with isolated_core_import(
        BASE_DIR / "Task04_Enforcement_Verification_Recovery" / "src",
        "adis_task04",
    ) as task4_module:
        verifier = task4_module.EnforcementVerifier()
        verification_results = [verifier.verify(item) for item in enforcements]
        if verification_results:
            verification_logger = task4_module.Task04Logger(verification_path)
            for result in verification_results:
                verification_logger.write(result)

        recoveries = []
        if recovery_id is not None:
            selected = [
                item for item in enforcements
                if str(item.get("enforcement_id")) == str(recovery_id)
            ]
            if len(selected) != 1:
                raise ValueError("Requested enforcement ID must match exactly one input record.")
            recovery = task4_module.RecoveryManager().recover(
                selected[0],
                authorized=recovery_authorized,
            )
            recoveries.append(recovery.to_dict())

            task4_module.Task04Logger(recovery_path).write(
                task4_module.RecoveryResult(**recoveries[0])
            )
        elif not verification_results:
            Path(verification_path).write_text("", encoding="utf-8")
        if not recoveries:
            Path(recovery_path).write_text("", encoding="utf-8")

    verifications = [item.to_dict() for item in verification_results]
    return {
        "status": "ready" if enforcements else "no_data",
        "enforcements_received": len(enforcements),
        "verifications": len(verifications),
        "recoveries": len(recoveries),
        "output_file": str(verification_path),
        "recovery_output_file": str(recovery_path),
    }


def run_task1_enforcement(findings, policy_path, log_path, results_path,
                          enforce=False):
    """Apply Task 01 policy to unified findings; safe dry-run unless opted in."""
    with isolated_core_import(
        BASE_DIR / "Task01_Prevention_Enforcement" / "src",
        "adis_enforcement",
    ) as task1_module:
        from importlib import import_module
        models = import_module("adis_enforcement.models")
        engine_module = import_module("adis_enforcement.engine")
        policy_module = import_module("adis_enforcement.policy")
        logging_module = import_module("adis_enforcement.logging_")

        policy = policy_module.Policy.load(str(policy_path))
        policy.dry_run = not enforce
        converted = []
        for index, item in enumerate(findings, start=1):
            detector = str(item.get("detector") or "unknown")
            evidence = item.get("evidence")
            evidence_list = evidence if isinstance(evidence, list) else ([evidence] if evidence is not None else [])
            details = item.get("details") if isinstance(item.get("details"), dict) else {}
            category = "protected_resource_modification"
            target = {}
            if detector == "Network":
                raw_type = details.get("indicator_type")
                field = details.get("matched_field")
                value = details.get("indicator_value")
                if value is None:
                    value = details.get("destination_ip") or details.get("source_ip")
                is_domain = raw_type == "domain" or field == "domain"
                category = "malicious_domain" if is_domain else "malicious_ip"
                if is_domain and value:
                    target["domain"] = value
                elif value:
                    target["ip"] = value
            elif detector == "Process Execution":
                ti_evidence = next((x for x in evidence_list if isinstance(x, dict) and x.get("threat_intelligence_id") is not None), {})
                category = "malicious_process" if ti_evidence else "unauthorized_execution"
                process_evidence = ti_evidence or next((x for x in evidence_list if isinstance(x, dict)), {})
                pid = process_evidence.get("pid", process_evidence.get("process_pid"))
                exe = process_evidence.get("executable") or process_evidence.get("exe") or process_evidence.get("file_path")
                if pid is not None:
                    target["pid"] = pid
                if exe:
                    target["exe"] = exe
                if exe and category == "unauthorized_execution":
                    target["path"] = exe
            elif detector == "Authentication Attacks":
                category = "malicious_ip"
                ev = next((x for x in evidence_list if isinstance(x, dict)), {})
                ip = ev.get("source_ip") or details.get("source_ip")
                if ip:
                    target["ip"] = ip
            else:
                ev = next((x for x in evidence_list if isinstance(x, dict)), {})
                path = ev.get("path") or ev.get("file_path") or details.get("path") or details.get("file_path")
                if path:
                    target["path"] = path
                pid = ev.get("pid", ev.get("process_pid"))
                if pid is not None:
                    target["pid"] = pid

            confirmed = bool(
                (detector == "Network" and str(item.get("rule_id", "")).startswith("TI-"))
                or any(isinstance(x, dict) and x.get("threat_intelligence_id") is not None for x in evidence_list)
            )
            confidence = item.get("confidence")
            try:
                confidence = float(confidence) if confidence is not None else 0.0
            except (TypeError, ValueError):
                confidence = 0.0
            if not 0 <= confidence <= 1:
                confidence = 0.0
            converted.append(models.Finding.from_dict({
                "finding_id": str(item.get("finding_id") or f"ADIS-{index}"),
                "module": detector,
                "category": category,
                "status": "confirmed" if confirmed else "suspicious",
                "confidence": confidence,
                "target": target,
                "timestamp": item.get("timestamp"),
                "evidence": evidence_list,
            }))

        engine = engine_module.EnforcementEngine(
            policy,
            logging_module.EnforcementLog(str(log_path)),
        )
        results = engine.handle_many(converted)
        Path(results_path).parent.mkdir(parents=True, exist_ok=True)
        with Path(results_path).open("w", encoding="utf-8") as stream:
            for result in results:
                stream.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
        counts = {}
        for result in results:
            counts[result.outcome] = counts.get(result.outcome, 0) + 1
        return {
            "status": "ready" if results else "no_data",
            "findings_received": len(findings),
            "enforcement_decisions": len(results),
            "outcomes": counts,
            "dry_run": policy.dry_run,
            "results_file": str(results_path),
        }
