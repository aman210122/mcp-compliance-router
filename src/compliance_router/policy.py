"""Policy engine: turn a classification into a routing decision.

The policy file (policy/routing_policy.yaml) declares model tiers and the
rule applied to each classification. Keeping this declarative mirrors how an
enterprise AI gateway externalizes routing rules from code.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

_DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policy" / "routing_policy.yaml"


@dataclass
class RoutingDecision:
    classification: str
    tier: str
    models: list[str]
    action: str          # route | redact_then_route | block
    audit_required: bool


class Policy:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else _DEFAULT_POLICY
        with open(self.path, "r", encoding="utf-8") as fh:
            self._raw = yaml.safe_load(fh)
        self.tiers: dict = self._raw["tiers"]
        self.rules: dict = self._raw["rules"]

    def decide(self, classification: str) -> RoutingDecision:
        rule = self.rules.get(classification)
        if rule is None:
            # Fail closed: unknown classification gets the most conservative rule.
            rule = {"action": "block", "tier": "restricted", "audit": True}
        tier = rule["tier"]
        return RoutingDecision(
            classification=classification,
            tier=tier,
            models=list(self.tiers.get(tier, {}).get("models", [])),
            action=rule["action"],
            audit_required=bool(rule.get("audit", True)),
        )
