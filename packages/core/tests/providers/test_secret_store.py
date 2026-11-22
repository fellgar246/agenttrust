"""``EnvSecretStore``: the shared contract plus reading the live process environment."""

from __future__ import annotations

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
