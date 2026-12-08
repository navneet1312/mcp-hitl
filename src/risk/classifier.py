"""
Risk Classification Engine
==========================
Loads the declarative policy registry (policies.yaml) and evaluates
each tool call to assign a risk tier: LOW, MODERATE, or HIGH.

Supports contextual escalation based on argument values (e.g., env=production).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import yaml


class RiskTier(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"

    def __lt__(self, other: "RiskTier") -> bool:
        order = {RiskTier.LOW: 0, RiskTier.MODERATE: 1, RiskTier.HIGH: 2}
        return order[self] < order[other]

    def __gt__(self, other: "RiskTier") -> bool:
        order = {RiskTier.LOW: 0, RiskTier.MODERATE: 1, RiskTier.HIGH: 2}
        return order[self] > order[other]

    def __le__(self, other: "RiskTier") -> bool:
        order = {RiskTier.LOW: 0, RiskTier.MODERATE: 1, RiskTier.HIGH: 2}
        return order[self] <= order[other]

    def __ge__(self, other: "RiskTier") -> bool:
        order = {RiskTier.LOW: 0, RiskTier.MODERATE: 1, RiskTier.HIGH: 2}
        return order[self] >= order[other]

    def requires_approval(self) -> bool:
        return self in (RiskTier.MODERATE, RiskTier.HIGH)

    def emoji(self) -> str:
        return {"LOW": "🟢", "MODERATE": "🟡", "HIGH": "🔴"}[self.value]


@dataclass
class ClassificationResult:
    tool_name: str
    risk_tier: RiskTier
    base_risk: RiskTier
    escalation_reason: str | None
    tool_description: str


class RiskClassifier:
    """Loads policies.yaml and classifies each tool call by risk tier."""

    _POLICIES_PATH = Path(__file__).parent / "policies.yaml"

    def __init__(self, policies_path: Path | None = None):
        self._path = policies_path or self._POLICIES_PATH
        self._registry: dict[str, Any] = {}
        self._load_policies()

    def _load_policies(self) -> None:
        with open(self._path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        self._registry = data.get("tools", {})

    def classify(self, tool_name: str, arguments: dict[str, Any]) -> ClassificationResult:
        """
        Classify the risk of a tool call.

        Args:
            tool_name: The MCP tool name (e.g., 'github_merge_pull_request')
            arguments: The validated argument dict for this call

        Returns:
            ClassificationResult with final risk tier and any escalation reason
        """
        policy = self._registry.get(tool_name)
        if policy is None:
            # Unknown tools default to HIGH — fail safe
            return ClassificationResult(
                tool_name=tool_name,
                risk_tier=RiskTier.HIGH,
                base_risk=RiskTier.HIGH,
                escalation_reason="Tool not found in policy registry — defaulting to HIGH (fail-safe).",
                tool_description="Unknown tool",
            )

        base_risk = RiskTier(policy["base_risk"])
        current_risk = base_risk
        escalation_reason: str | None = None

        # Evaluate escalation rules
        for rule in policy.get("escalation_rules", []):
            field = rule["field"]
            condition = rule["condition"]
            threshold = rule["value"]
            escalate_to = RiskTier(rule["escalate_to"])
            reason = rule.get("reason", "Escalation rule matched.")

            arg_value = arguments.get(field)
            if arg_value is None:
                continue

            matched = False
            # Normalize arg_value: handle Enum types by extracting their .value
            normalized_value = arg_value.value if hasattr(arg_value, "value") else arg_value
            if condition == "equals" and str(normalized_value) == str(threshold):
                matched = True
            elif condition == "gt" and isinstance(normalized_value, (int, float)) and normalized_value > threshold:
                matched = True
            elif condition == "contains" and isinstance(normalized_value, str) and threshold in normalized_value:
                matched = True

            if matched and escalate_to > current_risk:
                current_risk = escalate_to
                escalation_reason = reason

        return ClassificationResult(
            tool_name=tool_name,
            risk_tier=current_risk,
            base_risk=base_risk,
            escalation_reason=escalation_reason,
            tool_description=policy.get("description", ""),
        )
