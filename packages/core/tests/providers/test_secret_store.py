"""``EnvSecretStore``: the shared contract plus reading the live process environment."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from agenttrust_core.errors import SecretNotFoundError
from agenttrust_core.providers import SecretStore
from agenttrust_core.providers.local import EnvSecretStore
from agenttrust_core.testing.contracts import (
    CONTRACT_SECRET_NAME,
    CONTRACT_SECRET_VALUE,
    SecretStoreContract,
)


class TestEnvSecretStoreContract(SecretStoreContract):
    @pytest.fixture
    def secret_store(self) -> SecretStore:
        return EnvSecretStore({CONTRACT_SECRET_NAME: CONTRACT_SECRET_VALUE, "OTHER": "x"})


class TestEnvSecretStoreFromDotenvContract(SecretStoreContract):
    @pytest.fixture
    def secret_store(self, tmp_path: Path) -> SecretStore:
        (tmp_path / ".env").write_text(
            f"{CONTRACT_SECRET_NAME}='{CONTRACT_SECRET_VALUE}'\n", encoding="utf-8"
        )
        return EnvSecretStore({}, dotenv_path=tmp_path / ".env")


def test_reads_the_process_environment_on_every_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AT_TEST_TOKEN", raising=False)
    store = EnvSecretStore()
    assert not store.has("AT_TEST_TOKEN")
    monkeypatch.setenv("AT_TEST_TOKEN", "exported-later")
    assert store.get("AT_TEST_TOKEN").get_secret_value() == "exported-later"


def test_empty_value_is_a_defined_secret() -> None:
    store = EnvSecretStore({"EMPTY": ""})
    assert store.has("EMPTY")
    assert store.get("EMPTY").get_secret_value() == ""


def test_repr_and_errors_show_no_values() -> None:
    store = EnvSecretStore({"API_KEY": "sk-visible"})
    assert repr(store) == "EnvSecretStore()"
    with pytest.raises(SecretNotFoundError, match="'API_KEYS' is not set") as caught:
        store.get("API_KEYS")
    assert "sk-visible" not in str(caught.value)
    assert caught.value.code == "provider.secret_not_found"


def test_environment_wins_over_dotenv(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("A=from-dotenv\nB=only-dotenv\nC=dotenv\n", encoding="utf-8")
    store = EnvSecretStore({"A": "from-env", "C": ""}, dotenv_path=tmp_path / ".env")
    assert store.get("A").get_secret_value() == "from-env"
    assert store.get("B").get_secret_value() == "only-dotenv"
    assert store.get("C").get_secret_value() == ""  # set, even if empty
    assert store.has("B")
    assert repr(store) == "EnvSecretStore()"


def test_missing_dotenv_file_is_fine(tmp_path: Path) -> None:
    store = EnvSecretStore({}, dotenv_path=tmp_path / ".env")
    assert not store.has("A")


def test_bad_dotenv_lines_are_logged_without_content(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / ".env").write_text("A=1\nnot valid sk-leak\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="agenttrust.providers.secrets"):
        store = EnvSecretStore({}, dotenv_path=tmp_path / ".env")
    assert store.get("A").get_secret_value() == "1"
    assert f"{tmp_path / '.env'}:2: line ignored: expected NAME=value" in caplog.text
    assert "sk-leak" not in caplog.text
