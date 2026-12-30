"""Configurable security policy: loading, validation and lookups."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .models import Action, Category


class PolicyError(ValueError):
    pass


ALLOWED_ACTIONS = {
    Category.MALICIOUS_PROCESS.value: {Action.TERMINATE_PROCESS.value, Action.NONE.value},
    Category.UNAUTHORIZED_EXECUTION.value: {Action.BLOCK_EXECUTION.value, Action.TERMINATE_PROCESS.value, Action.NONE.value},
    Category.MALICIOUS_IP.value: {Action.BLOCK_IP.value, Action.NONE.value},
    Category.MALICIOUS_DOMAIN.value: {Action.BLOCK_DOMAIN.value, Action.NONE.value},
    Category.PROTECTED_RESOURCE_MODIFICATION.value: {Action.PROTECT_FILE.value, Action.NONE.value},
}


@dataclass
class Rule:
    category: str
    action: str
    min_confidence: float = 0.9


@dataclass
class Policy:
    version: int = 1
    dry_run: bool = False
    default_min_confidence: float = 0.9
    rules: Dict[str, Rule] = field(default_factory=dict)
    protected: Dict[str, List[Any]] = field(default_factory=dict)
    allowlist: Dict[str, List[Any]] = field(default_factory=dict)
    terminate_grace_seconds: float = 3.0

    def rule_for(self, category: str) -> Optional[Rule]:
        return self.rules.get(category)

    def p(self, key: str) -> List[Any]:
        return self.protected.get(key, [])

    def a(self, key: str) -> List[Any]:
        return self.allowlist.get(key, [])

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Policy":
        if not isinstance(d, dict):
            raise PolicyError("policy must be a JSON object")
        unknown = set(d) - {"version", "dry_run", "default_min_confidence", "rules",
                            "protected", "allowlist", "terminate_grace_seconds"}
        if unknown:
            raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
        dmc = d.get("default_min_confidence", 0.9)
        if not isinstance(dmc, (int, float)) or not 0 <= dmc <= 1:
            raise PolicyError("default_min_confidence must be between 0 and 1")
        rules: Dict[str, Rule] = {}
        for r in d.get("rules", []):
            cat, act = r.get("category"), r.get("action")
            if cat not in ALLOWED_ACTIONS:
                raise PolicyError(f"rule has unknown category: {cat!r}")
            if act not in ALLOWED_ACTIONS[cat]:
                raise PolicyError(f"action {act!r} is not valid for category {cat!r}")
            if cat in rules:
                raise PolicyError(f"duplicate rule for category {cat!r}")
            mc = r.get("min_confidence", dmc)
            if not isinstance(mc, (int, float)) or not 0 <= mc <= 1:
                raise PolicyError(f"min_confidence for {cat!r} must be between 0 and 1")
            rules[cat] = Rule(cat, act, float(mc))
        grace = d.get("terminate_grace_seconds", 3.0)
        if not isinstance(grace, (int, float)) or grace < 0:
            raise PolicyError("terminate_grace_seconds must be >= 0")
        return Policy(
            version=int(d.get("version", 1)), dry_run=bool(d.get("dry_run", False)),
            default_min_confidence=float(dmc), rules=rules,
            protected=copy.deepcopy(d.get("protected", {})), allowlist=copy.deepcopy(d.get("allowlist", {})),
            terminate_grace_seconds=float(grace),
        )

    @staticmethod
    def load(path: str) -> "Policy":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return Policy.from_dict(json.load(fh))
        except json.JSONDecodeError as e:
            raise PolicyError(f"invalid JSON in {path}: {e}")
