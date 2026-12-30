"""Adapter interface. Each adapter wraps ONE Linux mechanism.

Adapters never decide policy. They validate the concrete target, apply the
action, and return an AdapterResult carrying the state Task 04 needs.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Sequence


@dataclass
class AdapterResult:
    outcome: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)


class Rejected(Exception):
    """Raised when a safety check refuses the action."""


# A runner executes an argv list and returns (returncode, stdout, stderr).
# Injectable so tests never touch the real firewall.
Runner = Callable[[Sequence[str]], "tuple[int, str, str]"]


def default_runner(argv: Sequence[str]):
    try:
        p = subprocess.run(list(argv), capture_output=True, text=True, timeout=15)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "command timed out"


class Adapter:
    actions: List[str] = []

    def check(self, action: str, target: Dict[str, Any], policy) -> "AdapterResult | None":
        """Run the safety checks without changing anything (used by dry-run).

        Raises Rejected, returns a result if there is nothing left to do, else None.
        """
        return None

    def apply(self, action: str, target: Dict[str, Any], policy) -> AdapterResult:
        raise NotImplementedError
