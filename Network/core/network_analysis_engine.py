from core.network_rule_loader import NetworkRuleLoader
from core.network_matcher import NetworkMatcher
from core.network_behavior_analyzer import NetworkBehaviorAnalyzer


class NetworkAnalysisEngineError(Exception):
    """Raised when unified network analysis cannot be completed safely."""


class NetworkAnalysisEngine:

    def __init__(
        self,
        rule_loader=None,
        behavior_analyzer=None,
    ):
        try:
            self.rule_loader = rule_loader or NetworkRuleLoader()

            rules, ioc_index = self.rule_loader.load_all_with_iocs()

            self.matcher = NetworkMatcher(
                rules=rules,
                ioc_index=ioc_index,
            )

            self.behavior_analyzer = (
                behavior_analyzer
                or NetworkBehaviorAnalyzer(rules=rules)
            )

        except Exception as error:
            raise NetworkAnalysisEngineError(
                f"Failed to initialize network analysis engine: {error}"
            ) from error

        self.rules = rules
        self.ioc_index = ioc_index

    def analyze(self, events):
        if not isinstance(events, list):
            raise NetworkAnalysisEngineError(
                "Events must be provided as a list"
            )

        if any(not isinstance(event, dict) for event in events):
            raise NetworkAnalysisEngineError(
                "Every network event must be a dictionary"
            )

        ioc_findings = []

        for event in events:
            event_findings = self.matcher.match_event(event)

            for finding in event_findings:
                enriched_finding = dict(finding)
                enriched_finding["event_id"] = event.get("event_id")
                enriched_finding["detection_source"] = "ioc"
                ioc_findings.append(enriched_finding)

        try:
            behavior_result = self.behavior_analyzer.analyze(events)
        except Exception as error:
            raise NetworkAnalysisEngineError(
                f"Behavior analysis failed: {error}"
            ) from error

        behavior_findings = []

        for finding in behavior_result["findings"]:
            enriched_finding = dict(finding)
            enriched_finding["detection_source"] = "behavior"
            behavior_findings.append(enriched_finding)

        findings = ioc_findings + behavior_findings

        return {
            "analysis_status": "completed",
            "analyzed_events": len(events),
            "loaded_rules": len(self.rules),
            "loaded_iocs": len(self.ioc_index),
            "ioc_findings_count": len(ioc_findings),
            "behavior_findings_count": len(behavior_findings),
            "total_findings": len(findings),
            "findings": findings,
            "response_policy": "manual_review_only",
        }
