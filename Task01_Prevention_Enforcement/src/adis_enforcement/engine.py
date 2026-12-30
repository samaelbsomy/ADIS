"""The Prevention & Enforcement Engine."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Union

from .adapters import Adapter, FilesystemAdapter, NetworkAdapter, ProcessAdapter, Rejected
from .logging_ import EnforcementLog
from .models import Action, EnforcementResult, Finding, FindingError, FindingStatus, Outcome
from .policy import Policy


class EnforcementEngine:
    def __init__(self, policy: Policy, log: EnforcementLog, adapters: Optional[List[Adapter]] = None):
        self.policy, self.log = policy, log
        adapters = adapters if adapters is not None else [ProcessAdapter(), NetworkAdapter(), FilesystemAdapter()]
        self._by_action: Dict[str, Adapter] = {}
        for ad in adapters:
            for act in ad.actions:
                self._by_action[act] = ad

    def handle(self, finding: Union[Finding, Dict[str, Any]]) -> EnforcementResult:
        """Evaluate one finding, act if policy allows, log and return the result."""
        try:
            f = finding if isinstance(finding, Finding) else Finding.from_dict(finding)
        except FindingError as e:
            fid = finding.get("finding_id", "UNKNOWN") if isinstance(finding, dict) else "UNKNOWN"
            return self._finish(EnforcementResult(str(fid), Action.NONE.value, Outcome.REJECTED.value,
                                                  f"invalid finding: {e}"))
        res = self._decide(f)
        res.target = f.target
        return self._finish(res)

    def handle_many(self, findings: Iterable[Union[Finding, Dict[str, Any]]]) -> List[EnforcementResult]:
        return [self.handle(f) for f in findings]

    def _decide(self, f: Finding) -> EnforcementResult:
        def result(action, outcome, msg, details=None):
            return EnforcementResult(f.finding_id, action, outcome.value, msg, details=details or {})

        if f.status != FindingStatus.CONFIRMED.value:      # suspicious is never enforced
            return result(Action.NONE.value, Outcome.SKIPPED_SUSPICIOUS,
                          "suspicious finding queued for investigation; no enforcement applied")
        rule = self.policy.rule_for(f.category)
        if rule is None or rule.action == Action.NONE.value:
            return result(Action.NONE.value, Outcome.REJECTED, f"no enforcement rule for category {f.category!r}")
        if f.confidence < rule.min_confidence:
            return result(rule.action, Outcome.REJECTED,
                          f"confidence {f.confidence:.2f} below required {rule.min_confidence:.2f}")
        adapter = self._by_action.get(rule.action)
        if adapter is None:
            return result(rule.action, Outcome.REJECTED, f"no adapter available for action {rule.action!r}")
        try:
            if self.policy.dry_run:   # same safety checks as a real run, no changes
                ar = adapter.check(rule.action, f.target, self.policy)
                if ar is None:
                    return result(rule.action, Outcome.DRY_RUN, f"dry-run: would apply {rule.action}")
            else:
                ar = adapter.apply(rule.action, f.target, self.policy)
        except Rejected as e:
            return result(rule.action, Outcome.REJECTED, str(e))
        except Exception as e:  # never let an adapter crash the engine
            return result(rule.action, Outcome.FAILED, f"adapter error: {type(e).__name__}: {e}")
        return EnforcementResult(f.finding_id, rule.action, ar.outcome, ar.message, details=ar.details)

    def _finish(self, res: EnforcementResult) -> EnforcementResult:
        res.policy_version = self.policy.version
        self.log.write(res)
        return res
