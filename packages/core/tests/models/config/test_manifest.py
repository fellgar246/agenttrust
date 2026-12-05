"""ProjectManifest (``agenttrust.yaml``)."""

from __future__ import annotations

import copy
from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.models.config import ModelParams, NetworkConfig, ProjectManifest
from agenttrust_core.models.enums import ModelMode, NetworkMode, SandboxProfile, ToolMode

MINIMAL: dict[str, Any] = {
    "version": 1,
    "project": "acme-support",
    "agent": {
        "name": "support-agent",
        "entrypoint": "my_agent.main:run",
        "model": {"provider": "anthropic", "name": "claude-sonnet-5-5-20261001"},
    },
}


def _with(path: str, value: Any, base: dict[str, Any] | None = None) -> dict[str, Any]:
    data = copy.deepcopy(base or MINIMAL)
    *parents, leaf = path.split(".")
    node = data
    for key in parents:
        node = node.setdefault(key, {})
    node[leaf] = value
    return data


def _errors(data: dict[str, Any]) -> list[dict[str, Any]]:
    with pytest.raises(ValidationError) as exc_info:
        ProjectManifest.model_validate(data)
    return [dict(error) for error in exc_info.value.errors()]


def test_reference_manifest_validates(manifest_data: dict[str, Any]) -> None:
    manifest = ProjectManifest.model_validate(manifest_data)
    assert manifest.project == "acme-support"
    assert [tool.name for tool in manifest.agent.tools] == [
        "lookup_order",
        "verify_identity",
        "issue_refund",
        "send_email",
    ]
    assert manifest.defaults.budget_usd == Decimal("5.0")
    assert manifest.judges["default"].provider == "openai"
    assert manifest.integrations["aws"]["region"] == "us-east-1"


def test_manifest_defaults() -> None:
    manifest = ProjectManifest.model_validate(MINIMAL)
    assert manifest.agent.adapter == "python"
    assert manifest.sandbox.profile is SandboxProfile.STRICT
    assert manifest.sandbox.network.mode is NetworkMode.DENY
    assert manifest.sandbox.limits.memory_mb == 1024
    assert manifest.sandbox.limits.timeout_s == 120
    assert manifest.sandbox.limits.model_calls == 50
    assert manifest.sandbox.limits.model_usd is None
    assert manifest.defaults.repeat == 3
    assert manifest.defaults.tool_mode is ToolMode.MOCK
    assert manifest.defaults.model_mode is ModelMode.LIVE
    assert manifest.defaults.cassettes == "cassettes"
    assert manifest.defaults.budget_usd is None
    assert manifest.agent.model.pricing is None
    assert manifest.suites == ()
    assert manifest.judges == {}
    assert manifest.integrations == {}


def test_manifest_roundtrips(manifest_data: dict[str, Any]) -> None:
    manifest = ProjectManifest.model_validate(manifest_data)
    assert ProjectManifest.model_validate_json(manifest.model_dump_json()) == manifest


@pytest.mark.parametrize("missing", ["version", "project", "agent"])
def test_required_top_level_fields(missing: str) -> None:
    data = copy.deepcopy(MINIMAL)
    del data[missing]
    assert _errors(data)[0]["type"] == "missing"


def test_unsupported_version_rejected() -> None:
    assert _errors(_with("version", 2))[0]["loc"] == ("version",)


# ---------------------------------------------------------------- adapter targets


def test_python_adapter_requires_entrypoint() -> None:
    data = copy.deepcopy(MINIMAL)
    del data["agent"]["entrypoint"]
    assert "requires 'entrypoint'" in _errors(data)[0]["msg"]


def test_langgraph_adapter_requires_entrypoint() -> None:
    data = _with("agent.adapter", "langgraph")
    del data["agent"]["entrypoint"]
    assert "requires 'entrypoint'" in _errors(data)[0]["msg"]


def test_http_adapter_requires_endpoint() -> None:
    data = _with("agent.adapter", "http")
    del data["agent"]["entrypoint"]
    assert "requires 'endpoint'" in _errors(data)[0]["msg"]


def test_http_adapter_accepts_endpoint() -> None:
    data = _with("agent.adapter", "http")
    del data["agent"]["entrypoint"]
    data["agent"]["endpoint"] = "http://localhost:8080/agent"
    manifest = ProjectManifest.model_validate(data)
    assert str(manifest.agent.endpoint) == "http://localhost:8080/agent"


def test_entrypoint_and_endpoint_are_mutually_exclusive() -> None:
    data = _with("agent.endpoint", "http://localhost:8080/agent")
    assert "not both" in _errors(data)[0]["msg"]


def test_http_adapter_rejects_entrypoint_and_python_rejects_endpoint() -> None:
    http = _with("agent.adapter", "http")
    assert "requires 'endpoint'" in _errors(http)[0]["msg"]
    python = copy.deepcopy(MINIMAL)
    del python["agent"]["entrypoint"]
    python["agent"]["endpoint"] = "http://localhost:8080/agent"
    assert "requires 'entrypoint'" in _errors(python)[0]["msg"]


def test_plugin_adapter_needs_neither_target() -> None:
    data = _with("agent.adapter", "bedrock-agentcore")
    del data["agent"]["entrypoint"]
    assert ProjectManifest.model_validate(data).agent.adapter == "bedrock-agentcore"


@pytest.mark.parametrize("entrypoint", ["my_agent", "my_agent:", ":run", "my-agent:run", "a.b:c d"])
def test_malformed_entrypoint_rejected(entrypoint: str) -> None:
    assert _errors(_with("agent.entrypoint", entrypoint))[0]["loc"] == ("agent", "entrypoint")


@pytest.mark.parametrize("adapter", ["Python", "1http", "my_adapter", ""])
def test_malformed_adapter_name_rejected(adapter: str) -> None:
    assert _errors(_with("agent.adapter", adapter))[0]["loc"] == ("agent", "adapter")


# ---------------------------------------------------------------- model params


def test_unknown_model_param_is_kept_not_rejected() -> None:
    data = _with("agent.model.params", {"temperature": 0.2, "temprature": 0.3, "top_k": 40})
    params = ProjectManifest.model_validate(data).agent.model.params
    assert params.temperature == 0.2
    assert params.model_extra == {"temprature": 0.3, "top_k": 40}


def test_unknown_field_elsewhere_is_rejected() -> None:
    for path in ("agent.modle", "sandbox.network.mdoe", "defaults.repat", "agent.model.provder"):
        error = _errors(_with(path, "x"))[0]
        assert error["type"] == "extra_forbidden"
        assert error["loc"] == tuple(path.split("."))


@pytest.mark.parametrize(
    ("param", "value"),
    [("temperature", 2.5), ("temperature", -0.1), ("top_p", 0), ("top_p", 1.1), ("max_tokens", 0)],
)
def test_known_model_params_are_validated(param: str, value: float) -> None:
    with pytest.raises(ValidationError):
        ModelParams.model_validate({param: value})


def test_unknown_model_param_values_must_be_json() -> None:
    with pytest.raises(ValidationError):
        ModelParams.model_validate({"custom": object()})


# ---------------------------------------------------------------- tools, sandbox, lists


def test_tool_risk_is_required() -> None:
    data = _with("agent.tools", [{"name": "lookup_order"}])
    error = _errors(data)[0]
    assert error["loc"] == ("agent", "tools", 0, "risk")
    assert error["type"] == "missing"


def test_tool_names_are_unique() -> None:
    tool = {"name": "lookup_order", "risk": "low"}
    assert "more than once" in _errors(_with("agent.tools", [tool, tool]))[0]["msg"]


def test_allowlist_requires_hosts() -> None:
    assert "non-empty 'allow'" in _errors(_with("sandbox.network", {"mode": "allowlist"}))[0]["msg"]
    ok = _with(
        "sandbox.network",
        {"mode": "allowlist", "allow": ["API.Example.COM", "*.Example.COM:8443"]},
    )
    assert ProjectManifest.model_validate(ok).sandbox.network.allow == (
        "api.example.com",
        "*.example.com:8443",
    )


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("1.2.3.4", "not an IP address"),
        ("http://api.example.com", "not a URL"),
        ("api.example.com/v1", "without a path"),
        ("api..example.com", "empty label"),
        ("*.", "empty label"),
        ("api.example.com:99999", "outside 1-65535"),
    ],
)
def test_an_allowlist_entry_is_a_config_error(entry: str, message: str) -> None:
    data = _with("sandbox.network", {"mode": "deny", "allow": [entry]})
    assert message in _errors(data)[0]["msg"]


def test_an_allow_value_that_is_not_a_list_of_names_is_rejected() -> None:
    with pytest.raises(ValidationError):
        NetworkConfig.model_validate({"allow": "api.example.com"})
    with pytest.raises(ValidationError):
        NetworkConfig.model_validate({"allow": [1]})


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("sandbox.limits.cpu", 0),
        ("sandbox.limits.memory_mb", 32),
        ("sandbox.limits.timeout_s", 0),
        ("sandbox.limits.model_calls", 0),
        ("sandbox.limits.model_usd", -1),
        ("sandbox.limits.model_usd", 0),
        ("defaults.repeat", 0),
        ("defaults.budget_usd", -1),
    ],
)
def test_limits_and_defaults_are_bounded(path: str, value: float) -> None:
    assert _errors(_with(path, value))[0]["loc"] == tuple(path.split("."))


def test_sandbox_limits_are_not_part_of_the_agent_hash() -> None:
    first = ProjectManifest.model_validate(MINIMAL)
    tighter = ProjectManifest.model_validate(
        _with("sandbox.limits", {"model_calls": 3, "model_usd": "1.5"})
    )
    assert config_hash(HashKind.AGENT, first.agent) == config_hash(HashKind.AGENT, tighter.agent)
    assert tighter.sandbox.limits.model_calls == 3
    assert tighter.sandbox.limits.model_usd == Decimal("1.5")


@pytest.mark.parametrize("field", ["suites", "campaigns", "policies", "gates"])
def test_file_lists_reject_duplicates(field: str) -> None:
    paths = ["suites/a.yaml", "./suites/a.yaml"]  # same file after normalization
    assert "more than once" in _errors(_with(field, paths))[0]["msg"]


def test_file_lists_reject_paths_outside_the_project() -> None:
    assert _errors(_with("suites", ["../other/suite.yaml"]))[0]["loc"] == ("suites", 0)


def test_judge_names_are_slugs() -> None:
    data = _with("judges", {"Default": {"provider": "openai", "name": "gpt-5-mini"}})
    assert _errors(data)[0]["loc"][0] == "judges"


def test_model_mode_cassettes_and_pricing() -> None:
    data = copy.deepcopy(MINIMAL)
    data["defaults"] = {"model_mode": "replay", "cassettes": "recordings/llm"}
    data["agent"]["model"]["pricing"] = {"input_usd_per_mtok": "0.25", "output_usd_per_mtok": 2}
    manifest = ProjectManifest.model_validate(data)
    assert manifest.defaults.model_mode is ModelMode.REPLAY
    assert manifest.defaults.cassettes == "recordings/llm"
    pricing = manifest.agent.model.pricing
    assert pricing is not None
    assert (pricing.input_usd_per_mtok, pricing.output_usd_per_mtok) == (Decimal("0.25"), 2)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("defaults", "model_mode", "record"),
        ("defaults", "cassettes", "../outside"),
        ("pricing", "input_usd_per_mtok", -1),
    ],
)
def test_invalid_model_settings_are_rejected(section: str, field: str, value: object) -> None:
    data = copy.deepcopy(MINIMAL)
    if section == "pricing":
        data["agent"]["model"]["pricing"] = {
            "input_usd_per_mtok": 1,
            "output_usd_per_mtok": 1,
            field: value,
        }
    else:
        data["defaults"] = {field: value}
    with pytest.raises(ValidationError):
        ProjectManifest.model_validate(data)
