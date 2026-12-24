"""EnvManager keeps the OpenAI, Pushover and Slack secrets in <project>/.env.

Every test works on a temporary project folder and a clean environment, so it
never reads or prints the box's real keys.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from env_manager import EnvManager, load_env  # noqa: E402

KEYS = ("RAGNAR_OPENAI_API_KEY", "RAGNAR_PUSHOVER_USER_KEY",
        "RAGNAR_PUSHOVER_API_TOKEN", "RAGNAR_SLACK_WEBHOOK_URL")


@pytest.fixture
def em(tmp_path, monkeypatch):
    # setenv first so monkeypatch restores the original state on exit, even
    # when the code under test sets the variable itself.
    for key in KEYS:
        monkeypatch.setenv(key, "x")
        monkeypatch.delenv(key)
    return EnvManager(project_root=str(tmp_path))


def env_file(em):
    with open(em.env_file_path) as fh:
        return fh.read()


def test_no_env_file_means_no_token(em):
    assert em.get_token() is None
    assert em.get_token_status() == {"token_set": False}


def test_token_is_read_from_env_file(em):
    with open(em.env_file_path, "w") as fh:
        fh.write("# comment\nRAGNAR_OPENAI_API_KEY=sk-test-123456789\n")
    assert em.get_token() == "sk-test-123456789"
    assert em.get_token_status() == {"token_set": True, "preview": "sk-te...6789"}


def test_process_environment_wins_over_env_file(em, monkeypatch):
    with open(em.env_file_path, "w") as fh:
        fh.write("RAGNAR_OPENAI_API_KEY=from-file\n")
    monkeypatch.setenv("RAGNAR_OPENAI_API_KEY", "from-env")
    assert em.get_token() == "from-env"


def test_save_token_keeps_pushover_and_slack_keys(em):
    em.set_env_key("RAGNAR_PUSHOVER_USER_KEY", "user123")
    em.set_env_key("RAGNAR_PUSHOVER_API_TOKEN", "app456")
    em.set_env_key("RAGNAR_SLACK_WEBHOOK_URL", "https://hooks.example/abc")
    result = em.save_token("sk-new-token-0000")
    assert result["success"] is True
    text = env_file(em)
    assert "RAGNAR_OPENAI_API_KEY=sk-new-token-0000" in text
    assert "RAGNAR_PUSHOVER_USER_KEY=user123" in text
    assert "RAGNAR_PUSHOVER_API_TOKEN=app456" in text
    assert "RAGNAR_SLACK_WEBHOOK_URL=https://hooks.example/abc" in text
    assert os.environ["RAGNAR_OPENAI_API_KEY"] == "sk-new-token-0000"


def test_save_token_replaces_an_older_token(em):
    em.save_token("sk-old")
    em.save_token("sk-new")
    text = env_file(em)
    assert text.count("RAGNAR_OPENAI_API_KEY=") == 1
    assert "RAGNAR_OPENAI_API_KEY=sk-new" in text


def test_set_get_and_delete_one_key(em):
    em.set_env_key("RAGNAR_SLACK_WEBHOOK_URL", "https://hooks.example/a=b")
    assert em.get_env_key("RAGNAR_SLACK_WEBHOOK_URL") == "https://hooks.example/a=b"
    em.delete_env_key("RAGNAR_SLACK_WEBHOOK_URL")
    assert "RAGNAR_SLACK_WEBHOOK_URL" not in os.environ
    assert em.get_env_key("RAGNAR_SLACK_WEBHOOK_URL") is None


def test_load_env_does_not_overwrite_the_environment(em, monkeypatch):
    with open(em.env_file_path, "w") as fh:
        fh.write("RAGNAR_PUSHOVER_USER_KEY=from-file\nRAGNAR_SLACK_WEBHOOK_URL=hook\n")
    monkeypatch.setenv("RAGNAR_PUSHOVER_USER_KEY", "already-set")
    load_env(em.project_root)
    assert os.environ["RAGNAR_PUSHOVER_USER_KEY"] == "already-set"
    assert os.environ["RAGNAR_SLACK_WEBHOOK_URL"] == "hook"
