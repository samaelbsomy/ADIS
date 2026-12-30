"""Import recent ThreatFox IP/domain IOCs as pending ADIS records.

The API key is read from THREATFOX_AUTH_KEY and is never written to the DB,
logs, request URL, or repository. Imported indicators stay disabled/pending.
"""

from __future__ import annotations

import argparse
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from threat_intelligence.database import Database
from threat_intelligence.ioc_manager import add_ioc
from threat_intelligence.validator import DuplicateError


API_URL = "https://threatfox-api.abuse.ch/api/v1/"
SOURCE = "ThreatFox Community API"


def fetch_recent_iocs(auth_key: str, days: int = 1, opener=urlopen) -> list[dict]:
    if not auth_key or not auth_key.strip():
        raise ValueError("ThreatFox Auth-Key is required")
    if not 1 <= days <= 7:
        raise ValueError("days must be between 1 and 7")

    payload = json.dumps({"query": "get_iocs", "days": days}).encode("utf-8")
    request = Request(
        API_URL,
        data=payload,
        headers={
            "Auth-Key": auth_key.strip(),
            "Content-Type": "application/json",
            "User-Agent": "ADIS-Defensive-Collector/1.0",
        },
        method="POST",
    )
    try:
        with opener(request, timeout=30) as response:
            document = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError) as error:
        raise RuntimeError(f"ThreatFox request failed: {error}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("ThreatFox returned invalid JSON") from error

    if not isinstance(document, dict):
        raise RuntimeError("ThreatFox response was not a JSON object")
    status = document.get("query_status", "unknown")
    if status == "no_result":
        return []
    if status != "ok":
        raise RuntimeError(f"ThreatFox query status was {status!r}")
    data = document.get("data")
    if not isinstance(data, list):
        raise RuntimeError("ThreatFox response data was not a list")
    return data


def map_ioc(item: dict) -> dict | None:
    """Map only exact IP and domain indicators supported by ADIS."""
    if not isinstance(item, dict):
        return None
    ioc_type = item.get("ioc_type")
    value = item.get("ioc")
    if ioc_type == "ip":
        category = "malicious_ip"
    elif ioc_type in {"domain", "hostname"}:
        category = "malicious_domain"
    else:
        return None
    try:
        confidence_level = int(item.get("confidence_level", 0))
    except (TypeError, ValueError):
        return None
    if not isinstance(value, str) or not 0 <= confidence_level <= 100:
        return None
    return {
        "type": "ip" if ioc_type == "ip" else "domain",
        "category": category,
        "value": value,
        "source": f"{SOURCE} IOC {item.get('id', 'unknown')}",
        "confidence": float(confidence_level) / 100.0,
    }


def import_iocs(db: Database, items: list[dict]) -> dict:
    added = duplicate = unsupported = invalid = 0
    for item in items:
        data = map_ioc(item)
        if data is None:
            unsupported += 1
            continue
        try:
            add_ioc(db, data)
            added += 1
        except DuplicateError:
            duplicate += 1
        except (TypeError, ValueError):
            invalid += 1
    return {
        "source": SOURCE,
        "fetched": len(items),
        "added_pending": added,
        "duplicates": duplicate,
        "unsupported": unsupported,
        "invalid": invalid,
        "enabled": 0,
        "validity_status": "pending",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=1, help="Fetch IOCs first seen within 1-7 days.")
    parser.add_argument("--database", help="Task 02 SQLite database path.")
    args = parser.parse_args(argv)

    auth_key = os.environ.get("THREATFOX_AUTH_KEY", "")
    if not auth_key:
        parser.error("set THREATFOX_AUTH_KEY in the environment; the key is not stored by ADIS")

    try:
        items = fetch_recent_iocs(auth_key, days=args.days)
        db = Database(args.database) if args.database else Database()
        db.initialize()
        print(json.dumps(import_iocs(db, items), indent=2))
    except (RuntimeError, ValueError, OSError) as error:
        parser.exit(1, f"ThreatFox import failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
