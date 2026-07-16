"""
Sentinel — Policy Engine

Evaluates YAML-defined rules against computed risk scores to produce
an ALLOW / REVIEW / BLOCK decision.

Original logic from: policy_engine/evaluator.py
Changes: wrapped in a class, rules path from Settings, accepts a typed
         scores dict, returns a typed PolicyResult.
"""

from __future__ import annotations

import yaml
from dataclasses import dataclass
from pathlib import Path

from config.settings import Settings


@dataclass
class PolicyResult:
    """Output of the Policy Engine."""
    action: str        # ALLOW / REVIEW / BLOCK
    rule: str          # Name of the triggered rule (or "default")


from engines.base import BasePolicyProvider

class PolicyEngine(BasePolicyProvider):
    """
    Evaluates priority-ordered YAML rules against a dict of risk scores.

    Rules are evaluated in ascending priority order (1 = highest priority).
    The first matching rule determines the action. If no rule matches,
    the default_action from the YAML file is used.

    Rule schema (rules.yaml):
      rules:
        - name: block_exfiltration_behavior
          priority: 1
          condition:
            behavior_risk: ">0.8"
          action: BLOCK

    Supported condition operators: >=, <=, >, <, ==
    """

    def __init__(self, settings: Settings) -> None:
        self._rules, self._default_action = self._load_rules(settings)

    # ─────────────────────────────────────────────────────────────────
    # Rules Loading
    # ─────────────────────────────────────────────────────────────────

    def _load_rules(self, settings: Settings) -> tuple[list[dict], str]:
        """
        Load and sort rules from the YAML policy file.
        Rules are sorted ascending by priority so priority=1 runs first.
        """
        path = Path(settings.pipeline.policy_rules_path)
        with open(path) as f:
            config = yaml.safe_load(f)

        rules = sorted(
            config.get("rules", []),
            key=lambda r: r.get("priority", 999),
        )
        default_action = config.get("default_action", "REVIEW")
        return rules, default_action

    def reload(self, settings: Settings) -> None:
        """Hot-reload rules from disk (for runtime policy updates)."""
        self._rules, self._default_action = self._load_rules(settings)

    # ─────────────────────────────────────────────────────────────────
    # Public Evaluation
    # ─────────────────────────────────────────────────────────────────

    def evaluate(self, scores: dict[str, float]) -> PolicyResult:
        """
        Evaluate all rules against the provided scores dict.

        Args:
            scores: dict containing any combination of:
                    prompt_risk, context_risk, output_risk,
                    behavior_risk, keyword_risk, access_risk,
                    final_risk, ai_risk

        Returns:
            PolicyResult with the matched action and rule name.
        """
        for rule in self._rules:
            if self._rule_matches(rule, scores):
                return PolicyResult(action=rule["action"], rule=rule["name"])

        return PolicyResult(action=self._default_action, rule="default")

    # ─────────────────────────────────────────────────────────────────
    # Condition Evaluation
    # ─────────────────────────────────────────────────────────────────

    def _rule_matches(self, rule: dict, scores: dict[str, float]) -> bool:
        """Return True only if ALL conditions in the rule are satisfied."""
        for field, expr in rule.get("condition", {}).items():
            value = scores.get(field)
            if not self._check_condition(value, str(expr)):
                return False
        return True

    @staticmethod
    def _check_condition(value: float | None, expr: str) -> bool:
        """
        Evaluate a single condition expression against a value.
        expr format: one of ">0.8", ">=0.5", "<0.3", "<=0.7", "==1.0"
        """
        if value is None:
            return False
        try:
            if expr.startswith(">="):
                return value >= float(expr[2:])
            elif expr.startswith("<="):
                return value <= float(expr[2:])
            elif expr.startswith(">"):
                return value > float(expr[1:])
            elif expr.startswith("<"):
                return value < float(expr[1:])
            elif expr.startswith("=="):
                return value == float(expr[2:])
        except ValueError:
            pass
        return False
