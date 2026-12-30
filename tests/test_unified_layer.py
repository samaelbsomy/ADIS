import json

import pytest

from integration_adapters import ingest_unified_events


def write_jsonl(path, records, final_newline=True):
    payload = "".join(json.dumps(record) + "\n" for record in records)
    if not final_newline and payload:
        payload = payload[:-1]
    path.write_text(payload, encoding="utf-8")


def test_routes_events_by_source(tmp_path):
    source_path = tmp_path / "events.jsonl"
    write_jsonl(source_path, [
        {"source": "process", "event": {"event_id": "p1", "pid": 17}},
        {"source": "network", "event": {"event_id": "n1", "destination_ip": "192.0.2.1"}},
    ])

    paths = ingest_unified_events(source_path, tmp_path / "routed")

    assert json.loads(paths["process"].read_text(encoding="utf-8")) == {
        "event_id": "p1", "pid": 17
    }
    assert json.loads(paths["network"].read_text(encoding="utf-8")) == {
        "event_id": "n1", "destination_ip": "192.0.2.1"
    }
    assert paths["authentication"].read_text(encoding="utf-8") == ""


def test_watch_ingestion_skips_partial_final_line(tmp_path):
    source_path = tmp_path / "events.jsonl"
    write_jsonl(source_path, [
        {"source": "process", "event": {"event_id": "p1"}},
        {"source": "network", "event": {"event_id": "n1"}},
    ], final_newline=False)

    paths = ingest_unified_events(
        source_path,
        tmp_path / "routed",
        ignore_incomplete_final_line=True,
    )

    assert len(paths["process"].read_text(encoding="utf-8").splitlines()) == 1
    assert paths["network"].read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("record", [
    {"source": "unknown", "event": {}},
    {"source": "process", "event": []},
    [],
])
def test_rejects_invalid_event_envelope(tmp_path, record):
    source_path = tmp_path / "events.jsonl"
    write_jsonl(source_path, [record])

    with pytest.raises(ValueError):
        ingest_unified_events(source_path, tmp_path / "routed")


def test_rejects_malformed_json_line(tmp_path):
    source_path = tmp_path / "events.jsonl"
    source_path.write_text('{"source":"network",}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="invalid JSON"):
        ingest_unified_events(source_path, tmp_path / "routed")
