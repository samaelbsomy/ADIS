import json
from pathlib import Path


class EventIndex(dict):
    def __init__(self):
        super().__init__()
        self.duplicate_count = 0
        self.conflicts = []
        self.skipped_records = 0


def load_event_index(event_files):
    event_index = EventIndex()

    for file_path in event_files:
        path = Path(file_path)

        if not path.exists():
            event_index.skipped_records += 1
            continue

        with path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    event_index.skipped_records += 1
                    continue

                if not isinstance(event, dict):
                    event_index.skipped_records += 1
                    continue

                event_id = event.get("event_id")

                if not event_id:
                    event_index.skipped_records += 1
                    continue

                event_id = str(event_id)

                existing_events = event_index.setdefault(event_id, [])

                event_signature = json.dumps(
                    event,
                    sort_keys=True,
                    separators=(",", ":")
                )

                existing_signatures = {
                    json.dumps(
                        existing,
                        sort_keys=True,
                        separators=(",", ":")
                    )
                    for existing in existing_events
                }

                if event_signature in existing_signatures:
                    event_index.duplicate_count += 1
                    continue

                if existing_events:
                    event_index.conflicts.append({
                        "event_id": event_id,
                        "file": str(path),
                        "line": line_number,
                        "message": "Same event_id has different content"
                    })

                existing_events.append(event)

    return event_index


def get_referenced_events(finding, event_index):
    references = finding.get(
        "event_references",
        finding.get("event_reference", [])
    )

    if isinstance(references, str):
        references = [references]

    if not isinstance(references, list):
        return []

    events = []

    for reference in references:
        events.extend(event_index.get(str(reference), []))

    return events
