import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DOCS = os.path.join(REPO_ROOT, "docs")
SETTINGS = os.path.join(REPO_ROOT, "core", "config", "settings.py")

GUIDES = [
    "AUTOMATION_AND_SDK_GUIDE.md",
    "ENTERPRISE_ADOPTION_GUIDE.md",
    "HOW_SENTINEL_WORKS_END_TO_END.md",
    "MODEL_LIFECYCLE.md",
]

# Claims verified as FALSE or NOT_IMPLEMENTED against the code on main.
FORBIDDEN = {
    "sentinel init": "sentinel CLI is not implemented on main",
    "sentinel doctor": "sentinel CLI is not implemented on main",
    "sentinel deploy": "sentinel CLI is not implemented on main",
    "SIGKILL": "enforcement sends SIGTERM, and only when dry-run is off",
    "sentinel_verdicts_total": "metric does not exist; use sentinel_events_total",
    "sentinel_pipeline_latency_seconds": "metric is sentinel_processing_latency_seconds",
    "/api/v1/telemetry": "endpoint is POST /events/ai",
    'framework="langchain"': "track_event has no framework parameter",
    "policies:": "rules file top-level key is rules:",
    "Sentinel CLI": "no sentinel CLI exists on main",
    "sentinel` CLI": "no sentinel CLI exists on main",
    "`pipe`": "eBPF source modes are file, subprocess, binary_socket",
    "sidecar": "no sidecar exists in the chart or manifests",
    "Splunk": "no SIEM exporter is implemented",
    "Datadog": "no SIEM exporter is implemented",
    "huggingface_hub": "no Hugging Face download code exists on main",
    "hf_hub_download": "no Hugging Face download code exists on main",
}


NEGATION_MARKERS = (
    " not ", " no ", "never", "planned", "does not", "do not", "isn't", "doesn't",
    "not yet", "not implemented", "not on main", "stub", "unverified", "(planned)",
)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _claim_clauses(text):
    """Yield sentence-level clauses that assert something.

    A clause is skipped only if it contains a negation or planned marker, so a
    negated sentence cannot hide a false claim in another sentence on the same line.
    """
    for line in text.splitlines():
        for clause in re.split(r"(?<=[.;])\s+|\s+\|\s+", line):
            padded = " " + re.sub(r"[^a-z]+", " ", clause.lower()) + " "
            if any(marker in padded for marker in NEGATION_MARKERS):
                continue
            yield clause


def test_guides_contain_no_known_false_claims():
    problems = []
    for name in GUIDES:
        text = _read(os.path.join(DOCS, name))
        for line in _claim_clauses(text):
            for phrase, why in FORBIDDEN.items():
                if phrase.lower() in line.lower():
                    problems.append(f"{name}: '{phrase}' ({why}) :: {line.strip()[:120]}")
    assert not problems, "\n".join(problems)


def test_configuration_reference_documents_every_env_var():
    settings_text = _read(SETTINGS)
    env_vars = set(re.findall(r'_env(?:_bool|_int|_float)?\("(SENTINEL_[A-Z0-9_]+)"', settings_text))
    assert env_vars, "expected SENTINEL_* env vars in settings.py"
    config_doc = os.path.join(DOCS, "CONFIGURATION.md")
    assert os.path.exists(config_doc), "docs/CONFIGURATION.md is missing"
    text = _read(config_doc)
    missing = sorted(v for v in env_vars if v not in text)
    assert not missing, f"undocumented env vars: {missing}"


def test_guides_do_not_claim_hot_reload():
    for name in GUIDES:
        for line in _claim_clauses(_read(os.path.join(DOCS, name))):
            low = line.lower()
            assert "hot-reload" not in low and "hot reload" not in low, f"{name}: {line.strip()}"
            assert "reloads without restart" not in low, f"{name}: {line.strip()}"
