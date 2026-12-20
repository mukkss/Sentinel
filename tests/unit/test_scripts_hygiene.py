import os
import py_compile
import re

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")

HF_TOKEN_RE = re.compile(r"hf_[A-Za-z0-9]{20,}")
HOME_PATH_RE = re.compile(r"/home/")
# A literal token assigned or passed as a string, e.g. token="..." or HF_TOKEN = '...'
TOKEN_LITERAL_RE = re.compile(r"""(?i)\b(hf_token|hf_api_token|token|api_token|hf_key)\b\s*=\s*["'][^"']+["']""")

SCRIPT_FILES = sorted(
    os.path.join(SCRIPTS_DIR, f) for f in os.listdir(SCRIPTS_DIR) if f.endswith(".py")
)


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_every_script_compiles():
    assert SCRIPT_FILES, "scripts/ must contain at least one .py file"
    for path in SCRIPT_FILES:
        py_compile.compile(path, doraise=True)


def test_no_scripts_contain_local_home_paths_or_hf_tokens():
    offenders = []
    for path in SCRIPT_FILES:
        text = _read(path)
        if HOME_PATH_RE.search(text):
            offenders.append(f"{path}: contains '/home/'")
        if HF_TOKEN_RE.search(text):
            offenders.append(f"{path}: contains an hf_ token literal")
    assert not offenders, "\n".join(offenders)


@pytest.mark.parametrize("name", ["export_models.py", "upload_to_hf.py"])
def test_hf_token_is_never_a_literal(name):
    path = os.path.join(SCRIPTS_DIR, name)
    assert os.path.exists(path), f"{name} missing from scripts/"
    text = _read(path)
    assert not TOKEN_LITERAL_RE.search(text), f"{name} assigns a token string literal"


def test_upload_script_reads_token_from_env_only():
    text = _read(os.path.join(SCRIPTS_DIR, "upload_to_hf.py"))
    # The token must not be passed explicitly; huggingface_hub reads HF_TOKEN from the env.
    assert "token=" not in text
    assert "HF_TOKEN" in text, "upload_to_hf.py must document HF_TOKEN as the credential source"
