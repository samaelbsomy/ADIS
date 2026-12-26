from Task03_Cross_Module_Threat_Correlation.engine import correlate_findings


def make_finding(
    finding_id,
    module,
    timestamp,
    pid=100,
    uid=1000,
    source_ip=None
):
    return {
        "finding_id": finding_id,
        "source_module": module,
        "rule_id": "TEST-001",
        "severity": "high",
        "confidence": 0.9,
        "timestamp": timestamp,
        "process": {"pid": pid},
        "identity": {"uid": uid},
        "network": {"source_ip": source_ip},
        "event_references": [finding_id],
        "evidence": {},
        "reason": "Test finding"
    }


def test_same_process_findings_create_incident():
    findings = [
        make_finding("F1", "process", 1000),
        make_finding("F2", "privilege", 1100)
    ]

    incidents = correlate_findings(findings)

    assert any(
        incident["rule_id"] == "CORR-001"
        for incident in incidents
    )


def test_unrelated_processes_do_not_correlate():
    findings = [
        make_finding("F1", "process", 1000, pid=100),
        make_finding("F2", "privilege", 1100, pid=200, uid=2000)
    ]

    incidents = correlate_findings(findings)

    assert incidents == []


def test_duplicate_findings_do_not_create_false_incident():
    finding = make_finding("F1", "process", 1000)

    incidents = correlate_findings([finding, finding])

    assert incidents == []


def test_missing_correlation_fields_are_ignored():
    first = make_finding("F1", "process", 1000, pid=None, uid=None)
    second = make_finding("F2", "privilege", 1050, pid=None, uid=None)

    incidents = correlate_findings([first, second])

    assert incidents == []


def test_findings_outside_time_window_do_not_correlate():
    findings = [
        make_finding("F1", "process", 1000),
        make_finding("F2", "privilege", 2000)
    ]

    incidents = correlate_findings(findings)

    assert incidents == []


def test_same_user_across_modules_creates_incident():
    findings = [
        make_finding("F1", "authentication", 1000, pid=None, uid=1000),
        make_finding("F2", "process", 1200, pid=None, uid=1000)
    ]

    incidents = correlate_findings(findings)

    assert any(
        incident["rule_id"] == "CORR-002"
        for incident in incidents
    )


def test_incident_contains_linked_findings_and_evidence():
    findings = [
        make_finding("F1", "process", 1000),
        make_finding("F2", "privilege", 1100)
    ]

    incidents = correlate_findings(findings)
    incident = next(
        item for item in incidents
        if item["rule_id"] == "CORR-001"
    )

    assert set(incident["finding_ids"]) == {"F1", "F2"}
    assert len(incident["evidence"]) == 2
    assert incident["correlation"]["value"] == "100"
    assert incident["timestamp_start"] == 1000
    assert incident["timestamp_end"] == 1100
