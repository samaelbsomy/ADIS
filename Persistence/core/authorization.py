import json
from pathlib import Path


VALID_DECISIONS = {"authorized", "unauthorized"}


class AuthorizationEngine:

    CATEGORY_ALIASES = {
        "systemd_service": "systemd"
    }

    def __init__(self, policy_path=None):
        self.policy_path = Path(
            policy_path or "rules/authorization_policy.json"
        )
        self.policies = []
        self.errors = []
        self.load_policies()

    def normalize_category(self, category):
        if not isinstance(category, str):
            return None

        category = category.strip().lower()
        return self.CATEGORY_ALIASES.get(category, category)

    def load_policies(self):
        self.policies = []
        self.errors = []

        try:
            with self.policy_path.open(encoding="utf-8") as file:
                data = json.load(file)
        except (OSError, json.JSONDecodeError) as error:
            self.errors.append(str(error))
            return []

        if not isinstance(data, dict):
            self.errors.append("Policy document must be an object")
            return []

        if not isinstance(data.get("policy_version"), str):
            self.errors.append("Invalid or missing policy_version")

        if data.get("default_decision") != "unknown":
            self.errors.append(
                "default_decision must be 'unknown'"
            )

        policies = data.get("policies")

        if not isinstance(policies, list):
            self.errors.append("'policies' must be a list")
            return []

        seen_ids = set()

        for index, policy in enumerate(policies):
            if not isinstance(policy, dict):
                self.errors.append(
                    f"Policy {index}: must be an object"
                )
                continue

            required = {
                "policy_id", "category", "event", "path", "decision"
            }

            if not required.issubset(policy):
                self.errors.append(
                    f"Policy {index}: missing required fields"
                )
                continue

            policy_id = policy["policy_id"]
            category = policy["category"]
            event_name = policy["event"]
            path = policy["path"]
            decision = policy["decision"]

            if not all(
                isinstance(value, str) and value.strip()
                for value in (
                    policy_id, category, event_name, path, decision
                )
            ):
                self.errors.append(
                    f"Policy {index}: fields must be non-empty strings"
                )
                continue

            if policy_id in seen_ids:
                self.errors.append(
                    f"Policy {index}: duplicate policy_id {policy_id}"
                )
                continue

            seen_ids.add(policy_id)

            if not path.startswith("/"):
                self.errors.append(
                    f"Policy {index}: path must be absolute"
                )
                continue

            if decision not in VALID_DECISIONS:
                self.errors.append(
                    f"Policy {index}: invalid decision"
                )
                continue

            self.policies.append(policy)

        # Fail-closed: reject the entire policy set if any error exists.
        if self.errors:
            self.policies = []
            return []

        return self.policies

    def evaluate(self, event):
        if not isinstance(event, dict):
            return "unknown"

        category = self.normalize_category(event.get("category"))
        event_name = event.get("event")
        event_path = event.get("path")

        if (
            category is None
            or not isinstance(event_name, str)
            or not isinstance(event_path, str)
            or not event_path.startswith("/")
        ):
            return "unknown"

        matching_decisions = {
            policy["decision"]
            for policy in self.policies
            if (
                self.normalize_category(policy["category"]) == category
                and policy["event"] == event_name
                and policy["path"] == event_path
            )
        }

        if len(matching_decisions) != 1:
            return "unknown"

        return matching_decisions.pop()


if __name__ == "__main__":
    engine = AuthorizationEngine()

    print("Policies loaded:", len(engine.policies))
    print("Policy errors:", len(engine.errors))
