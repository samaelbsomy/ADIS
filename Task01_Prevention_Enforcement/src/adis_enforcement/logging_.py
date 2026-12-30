"""Structured JSON-lines enforcement log (one record per decision)."""
from __future__ import annotations

import json
import os
import threading
from typing import Any, Dict, List

from .models import EnforcementResult


class EnforcementLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def write(self, result: EnforcementResult) -> None:
        rec = {
            "finding_id": result.finding_id, "action": result.action,
            "timestamp": result.timestamp, "result": result.outcome,
            "message": result.message, "enforcement_id": result.enforcement_id,
            "policy_version": result.policy_version, "target": result.target,
            "details": result.details,
        }
        line = json.dumps(rec, sort_keys=True, default=str)
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())

    def read_all(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        with open(self.path, "r", encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]
