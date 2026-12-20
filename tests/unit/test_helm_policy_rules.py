import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VALUES = os.path.join(REPO_ROOT, "deployment", "helm", "sentinel", "values.yaml")
ENGINE = os.path.join(REPO_ROOT, "core", "engines", "policy_engine.py")
ALLOWED_FIELDS = {
    "prompt_risk", "context_risk", "output_risk", "behavior_risk", "keyword_risk", "access_risk",
}


def _policy_rules_block(text):
    match = re.search(r"^policyRules:\s*\|\n((?:[ \t]+.*\n?|\n)+)", text, re.MULTILINE)
    assert match, "values.yaml has no policyRules block"
    return match.group(1)


def test_chart_default_rules_use_the_engine_schema():
    block = _policy_rules_block(open(VALUES, encoding="utf-8").read())
    assert re.search(r"^\s*rules:\s*$", block, re.MULTILINE), "policyRules must use top-level 'rules:'"
    assert "policies:" not in block, "'policies:' is not read by PolicyEngine"


def test_chart_default_rules_only_reference_real_fields():
    block = _policy_rules_block(open(VALUES, encoding="utf-8").read())
    fields = set(re.findall(r"^\s*([a-z_]+_risk):\s*\"?[<>=]", block, re.MULTILINE))
    assert fields, "expected at least one condition field in policyRules"
    assert fields <= ALLOWED_FIELDS, f"unknown condition fields: {sorted(fields - ALLOWED_FIELDS)}"


def test_chart_default_rules_parse_and_use_valid_actions():
    import yaml

    text = open(VALUES, encoding="utf-8").read()
    block = _policy_rules_block(text)
    config = yaml.safe_load(block)
    assert config["default_action"] in {"ALLOW", "REVIEW", "BLOCK"}
    assert config["rules"], "chart default must ship at least one rule"
    for rule in config["rules"]:
        assert rule["action"] in {"ALLOW", "REVIEW", "BLOCK"}, rule
        assert isinstance(rule["condition"], dict) and rule["condition"], rule
