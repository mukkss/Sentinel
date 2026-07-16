import yaml
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

with open(BASE_DIR / "policy_engine/rules.yaml") as f:
    rules_config = yaml.safe_load(f)


def check_condition(value, expr):
    if value is None:
        return False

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
    else:
        return False


def evaluate_policy(scores: dict):
    """
    scores = {
        prompt_risk,
        context_risk,
        output_risk,
        behavior_risk,
        keyword_risk,
        access_risk
    }
    """

    rules = sorted(
        rules_config["rules"],
        key=lambda x: x.get("priority", 999)
    )

    for rule in rules:
        match = True

        for key, expr in rule["condition"].items():
            val = scores.get(key)

            if not check_condition(val, expr):
                match = False
                break

        if match:
            return {
                "action": rule["action"],
                "rule": rule["name"]
            }

    return {
        "action": rules_config["default_action"],
        "rule": "default"
    }