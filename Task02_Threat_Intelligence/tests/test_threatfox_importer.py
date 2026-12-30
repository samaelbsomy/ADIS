import json

from threat_intelligence.database import Database
from threat_intelligence.ioc_manager import list_iocs
from threat_intelligence.threatfox_importer import (
    fetch_recent_iocs,
    import_iocs,
    map_ioc,
)


def test_maps_only_ip_and_domain_iocs():
    assert map_ioc({"id": 1, "ioc_type": "ip", "ioc": "192.0.2.5", "confidence_level": 85}) == {
        "type": "ip",
        "category": "malicious_ip",
        "value": "192.0.2.5",
        "source": "ThreatFox Community API IOC 1",
        "confidence": 0.85,
    }
    assert map_ioc({"ioc_type": "url", "ioc": "https://example.invalid/a", "confidence_level": 99}) is None


def test_import_keeps_indicators_pending_and_disabled(tmp_path):
    db = Database(tmp_path / "intel.db")
    db.initialize()
    items = [
        {"id": 10, "ioc_type": "domain", "ioc": "malware.example", "confidence_level": 80},
        {"id": 11, "ioc_type": "url", "ioc": "https://malware.example/a", "confidence_level": 90},
    ]

    first = import_iocs(db, items)
    second = import_iocs(db, items)
    stored = list_iocs(db)

    assert first["added_pending"] == 1
    assert first["unsupported"] == 1
    assert second["duplicates"] == 1
    assert len(stored) == 1
    assert stored[0].enabled is False
    assert stored[0].validity_status.value == "pending"


def test_fetch_uses_auth_header_and_bounded_days():
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"query_status": "ok", "data": [{"id": "1"}]}).encode()

    def opener(request, timeout):
        assert request.get_header("Auth-key") == "test-only-key"
        assert timeout == 30
        assert json.loads(request.data) == {"query": "get_iocs", "days": 2}
        return Response()

    assert fetch_recent_iocs("test-only-key", days=2, opener=opener) == [{"id": "1"}]

