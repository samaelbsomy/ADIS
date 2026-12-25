
import pytest
from pydantic import ValidationError

from threat_intelligence.schemas import IOC


@pytest.fixture
def valid_ioc_data():

    return {
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.10",
        "source": "Test Source",
        "confidence": 0.85
    }


def test_valid_ioc(valid_ioc_data):

    ioc = IOC(**valid_ioc_data)

    assert ioc.confidence == 0.85
    assert ioc.version == 1
    assert ioc.enabled is False
    assert ioc.validity_status == "pending"


@pytest.mark.parametrize(
    "confidence",
    [-0.1, 1.1, 100]
)
def test_invalid_confidence(
    valid_ioc_data,
    confidence
):

    valid_ioc_data["confidence"] = confidence

    with pytest.raises(ValidationError):
        IOC(**valid_ioc_data)


def test_invalid_type(valid_ioc_data):

    valid_ioc_data["type"] = "unknown"

    with pytest.raises(ValidationError):
        IOC(**valid_ioc_data)


def test_missing_source(valid_ioc_data):

    del valid_ioc_data["source"]

    with pytest.raises(ValidationError):
        IOC(**valid_ioc_data)


def test_empty_value(valid_ioc_data):

    valid_ioc_data["value"] = ""

    with pytest.raises(ValidationError):
        IOC(**valid_ioc_data)


def test_unique_ids(valid_ioc_data):

    first = IOC(**valid_ioc_data)
    second = IOC(**valid_ioc_data)

    assert first.id != second.id


from threat_intelligence.schemas import (
    ADISRule,
    ManagedRule
)


@pytest.fixture
def adis_rule_data():

    return {
        "rule_id": "PROC-002",
        "rule_name": "Downloader Piped to Shell",
        "threat_category": "process_execution",
        "description": "Detect suspicious commands.",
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
    }


def test_valid_adis_rule(adis_rule_data):

    rule = ADISRule(**adis_rule_data)

    assert rule.rule_id == "PROC-002"
    assert rule.severity == "high"


def test_original_format_preserved(adis_rule_data):

    rule = ADISRule(**adis_rule_data)

    assert rule.model_dump(
        mode="json"
    ) == adis_rule_data


def test_missing_detection(adis_rule_data):

    del adis_rule_data["detection"]

    with pytest.raises(ValidationError):
        ADISRule(**adis_rule_data)


def test_invalid_severity(adis_rule_data):

    adis_rule_data["severity"] = "unknown"

    with pytest.raises(ValidationError):
        ADISRule(**adis_rule_data)


def test_empty_conditions(adis_rule_data):

    adis_rule_data["detection"]["conditions"] = {}

    with pytest.raises(ValidationError):
        ADISRule(**adis_rule_data)


def test_managed_rule(adis_rule_data):

    managed = ManagedRule(
        rule=ADISRule(**adis_rule_data),
        module="process",
        source="Test Source",
        confidence=0.85
    )

    assert managed.version == 1
    assert managed.validity_status == "pending"


def test_invalid_managed_confidence(adis_rule_data):

    with pytest.raises(ValidationError):

        ManagedRule(
            rule=ADISRule(**adis_rule_data),
            module="process",
            source="Test Source",
            confidence=1.5
        )


def test_pending_rule_cannot_export(adis_rule_data):

    managed = ManagedRule(
        rule=ADISRule(**adis_rule_data),
        module="process",
        source="Test Source",
        confidence=0.85
    )

    with pytest.raises(ValueError):
        managed.export_rule()


def test_invalid_response_action(adis_rule_data):

    adis_rule_data["response"]["action"] = "unknown"

    with pytest.raises(ValidationError):
        ADISRule(**adis_rule_data)







from threat_intelligence.schemas import (
    IOCCreate,
    RuleCreate
)


def test_ioc_create_safe_defaults(valid_ioc_data):

    ioc = IOCCreate(
        **valid_ioc_data
    ).to_ioc()

    assert ioc.version == 1
    assert ioc.enabled is False
    assert ioc.validity_status == "pending"


@pytest.mark.parametrize("field,value", [
    ("id", "IOC-CUSTOM"),
    ("version", 99),
    ("enabled", True),
    ("validity_status", "valid"),
])
def test_ioc_create_reject_metadata(
    valid_ioc_data,
    field,
    value
):

    with pytest.raises(ValidationError):

        IOCCreate(
            **{**valid_ioc_data, field: value}
        )


def test_ioc_create_reject_boolean_confidence(
    valid_ioc_data
):

    with pytest.raises(ValidationError):

        IOCCreate(
            **{
                **valid_ioc_data,
                "confidence": True
            }
        )


def test_ioc_create_reject_naive_expiration(
    valid_ioc_data
):

    with pytest.raises(ValidationError):

        IOCCreate(
            **{
                **valid_ioc_data,
                "expires_at": "2027-01-01T00:00:00"
            }
        )


def test_rule_create_safe_defaults(adis_rule_data):

    original = ADISRule(**adis_rule_data)

    managed = RuleCreate(
        rule=original,
        module="process",
        source="Test Source",
        confidence=0.85
    ).to_managed_rule()

    assert original.enabled is True

    assert managed.rule.enabled is False

    assert managed.version == 1

    assert managed.validity_status == "pending"

    with pytest.raises(ValueError):
        managed.export_rule()


@pytest.mark.parametrize("field,value", [
    ("version", 99),
    ("validity_status", "valid"),
])
def test_rule_create_reject_metadata(
    adis_rule_data,
    field,
    value
):

    data = {
        "rule": adis_rule_data,
        "module": "process",
        "source": "Test Source",
        "confidence": 0.85,
        field: value
    }

    with pytest.raises(ValidationError):

        RuleCreate(**data)
