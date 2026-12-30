
from datetime import timedelta

import pytest

from threat_intelligence.schemas import utc_now
from threat_intelligence.validator import validate_ioc


def ioc_data(ioc_type, category, value):

    return {
        "type": ioc_type,
        "category": category,
        "value": value,
        "source": "Test Source",
        "confidence": 0.85
    }


@pytest.mark.parametrize(
    "ioc_type,category,value,expected",
    [
        (
            "ip",
            "malicious_ip",
            "192.0.2.10",
            "192.0.2.10"
        ),
        (
            "ip",
            "malicious_ip",
            "2001:0DB8:0:0::1",
            "2001:db8::1"
        ),
        (
            "domain",
            "malicious_domain",
            "Example.COM.",
            "example.com"
        ),
        (
            "file_hash",
            "malicious_process",
            "A" * 64,
            "a" * 64
        ),
        (
            "process_name",
            "malicious_process",
            "SampleProcess",
            "SampleProcess"
        ),
        (
            "path",
            "protected_resource_modification",
            "/etc/example.conf",
            "/etc/example.conf"
        ),
    ]
)
def test_valid_ioc(
    ioc_type,
    category,
    value,
    expected
):

    ioc = validate_ioc(
        ioc_data(ioc_type, category, value)
    )

    assert ioc.value == expected
    assert ioc.enabled is False
    assert ioc.validity_status == "pending"


@pytest.mark.parametrize(
    "ioc_type,category,value",
    [
        ("ip", "malicious_ip", "999.0.0.1"),
        ("ip", "malicious_ip", "fe80::1%eth0"),
        (
            "domain",
            "malicious_domain",
            "https://example.com"
        ),
        (
            "domain",
            "malicious_domain",
            "-example.com"
        ),
        (
            "domain",
            "malicious_domain",
            "example..com"
        ),
        (
            "domain",
            "malicious_domain",
            "192.0.2.10"
        ),
        (
            "file_hash",
            "malicious_process",
            "g" * 64
        ),
        (
            "file_hash",
            "malicious_process",
            "abc123"
        ),
        (
            "process_name",
            "malicious_process",
            "/tmp/sample"
        ),
        (
            "path",
            "protected_resource_modification",
            "relative/file"
        ),
        (
            "path",
            "protected_resource_modification",
            "/etc/../file"
        ),
        (
            "ip",
            "malicious_domain",
            "192.0.2.10"
        ),
    ]
)
def test_invalid_ioc(
    ioc_type,
    category,
    value
):

    with pytest.raises(ValueError):

        validate_ioc(
            ioc_data(ioc_type, category, value)
        )


def test_expired_ioc():

    data = ioc_data(
        "ip",
        "malicious_ip",
        "192.0.2.10"
    )

    data["expires_at"] = (
        utc_now() - timedelta(days=1)
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):
        validate_ioc(data)


def test_future_expiration():

    data = ioc_data(
        "ip",
        "malicious_ip",
        "192.0.2.10"
    )

    data["expires_at"] = (
        utc_now() + timedelta(days=1)
    )

    assert (
        validate_ioc(data).expires_at
        == data["expires_at"]
    )


def test_reject_forced_activation():

    data = ioc_data(
        "ip",
        "malicious_ip",
        "192.0.2.10"
    )

    data["enabled"] = True

    with pytest.raises(ValueError):
        validate_ioc(data)



from threat_intelligence.validator import validate_rule


@pytest.fixture
def rule_data():

    return {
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


def test_valid_process_rule(rule_data):

    managed = validate_rule(rule_data)

    assert managed.rule.rule_id == "PROC-002"
    assert managed.rule.enabled is False
    assert managed.validity_status == "pending"
    assert managed.version == 1

    assert rule_data["rule"]["enabled"] is True


@pytest.mark.parametrize(
    "field,value",
    [
        ("download_tool", []),
        ("download_tool", "curl"),
        ("download_tool", ["unsupported"]),
        ("download_tool", ["curl", "curl"]),
        ("shell_interpreter", [42]),
        ("shell_interpreter", ["unknown"]),
        ("pipe_operator", "&&"),
    ]
)
def test_invalid_rule_condition(
    rule_data,
    field,
    value
):

    rule_data["rule"]["detection"]["conditions"][
        field
    ] = value

    with pytest.raises(ValueError):

        validate_rule(rule_data)


@pytest.mark.parametrize(
    "field",
    [
        "download_tool",
        "pipe_operator",
        "shell_interpreter"
    ]
)
def test_missing_condition(rule_data, field):

    del rule_data["rule"]["detection"][
        "conditions"
    ][field]

    with pytest.raises(ValueError):

        validate_rule(rule_data)


def test_unexpected_condition(rule_data):

    rule_data["rule"]["detection"]["conditions"][
        "extra"
    ] = True

    with pytest.raises(ValueError):

        validate_rule(rule_data)


def test_unsupported_rule_module(rule_data):

    rule_data["module"] = "network"

    with pytest.raises(
        ValueError,
        match="network threat category"
    ):

        validate_rule(rule_data)


@pytest.mark.parametrize(
    "module,category,detection_type,conditions",
    [
        (
            "network",
            "suspicious_beaconing",
            "network_behavior",
            {
                "behavior": "suspicious_beaconing",
                "window_seconds": 300,
                "min_connections": 5,
                "max_interval_deviation_percent": 10,
            },
        ),
        (
            "network",
            "network_scanning",
            "network_behavior",
            {
                "behavior": "network_scanning",
                "window_seconds": 60,
                "min_unique_ports": 10,
                "min_unique_destinations": 5,
            },
        ),
        (
            "persistence",
            "persistence_change",
            "persistence_event",
            {
                "category": "cron",
                "event": "cron_modified",
                "authorized": False,
            },
        ),
    ],
)
def test_valid_network_and_persistence_rules(
    module, category, detection_type, conditions
):
    data = {
        "rule": {
            "rule_id": f"{module.upper()}-MANAGED-001",
            "rule_name": "Managed detection rule",
            "threat_category": category,
            "description": "Validated rule for integrated ADIS detection.",
            "severity": "high",
            "enabled": True,
            "detection": {
                "type": detection_type,
                "conditions": conditions,
            },
            "response": {"action": "investigate"},
        },
        "module": module,
        "source": "Team reviewed rule",
        "confidence": 0.9,
    }

    managed = validate_rule(data)

    assert managed.module.value == module
    assert managed.validity_status == "pending"
    assert managed.rule.enabled is False


def test_persistence_rule_rejects_unknown_event_pair():
    data = {
        "rule": {
            "rule_id": "PERSIST-MANAGED-INVALID",
            "rule_name": "Invalid persistence rule",
            "threat_category": "persistence_change",
            "description": "Invalid event pair.",
            "severity": "high",
            "enabled": True,
            "detection": {
                "type": "persistence_event",
                "conditions": {
                    "category": "cron",
                    "event": "service_created",
                    "authorized": False,
                },
            },
            "response": {"action": "investigate"},
        },
        "module": "persistence",
        "source": "Team reviewed rule",
        "confidence": 0.9,
    }

    with pytest.raises(ValueError, match="category/event pair"):
        validate_rule(data)


def test_unsupported_detection_type(rule_data):

    rule_data["rule"]["detection"][
        "type"
    ] = "unknown"

    with pytest.raises(
        ValueError,
        match="detection type"
    ):

        validate_rule(rule_data)


def test_unsupported_threat_category(rule_data):

    rule_data["rule"][
        "threat_category"
    ] = "unknown"

    with pytest.raises(
        ValueError,
        match="category"
    ):

        validate_rule(rule_data)


def test_expired_rule(rule_data):

    rule_data["expires_at"] = (
        utc_now() - timedelta(days=1)
    )

    with pytest.raises(
        ValueError,
        match="expired"
    ):

        validate_rule(rule_data)


def test_invalid_response_action(rule_data):

    rule_data["rule"]["response"][
        "action"
    ] = "unknown"

    with pytest.raises(ValueError):

        validate_rule(rule_data)


def test_rule_reject_forced_validity(rule_data):

    rule_data["validity_status"] = "valid"

    with pytest.raises(ValueError):

        validate_rule(rule_data)
