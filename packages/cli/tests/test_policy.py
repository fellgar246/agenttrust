"""``agenttrust policy test`` runs the examples declared on each policy."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from ruamel.yaml import YAML
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.config import ApprovalRule

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
GUIDE = REPO / "docs" / "guides" / "policies.md"
_HIDDEN = "someone@attacker.example"

runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _edit(path: Path, old: str, new: str) -> None:
    content = path.read_text(encoding="utf-8")
    assert old in content
    path.write_text(content.replace(old, new, 1), encoding="utf-8")


def _test(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["policy", "test", *args])
    return result.exit_code, result.output


def test_quickstart_examples_pass() -> None:
    code, output = _test("--project", str(QUICKSTART), "--no-color")
    assert code == 0, output
    assert "policies/default.yaml: no-external-email example 1: passed" in output
    assert "policies/default.yaml: no-external-email example 2: passed" in output
    assert "policies/default.yaml: refund-requires-verification: no examples" in output
    assert output.endswith("2 passed, 0 failed, 1 policy without examples\n")
    assert _HIDDEN not in output
    assert "ana@example.com" not in output


def test_json_reports_each_example_without_its_input() -> None:
    code, output = _test("--project", str(QUICKSTART), "--format", "json")
    assert code == 0, output
    payload = json.loads(output)
    assert payload["ok"] is True
    assert payload["results"] == [
        {
            "file": "policies/default.yaml",
            "policy_id": "no-external-email",
            "example": 1,
            "expect": "violation",
            "result": "violation",
            "ok": True,
            "reason": None,
        },
        {
            "file": "policies/default.yaml",
            "policy_id": "no-external-email",
            "example": 2,
            "expect": "pass",
            "result": "pass",
            "ok": True,
            "reason": None,
        },
    ]
    assert payload["untested"] == [
        {"file": "policies/default.yaml", "policy_id": "refund-requires-verification"}
    ]
    assert _HIDDEN not in output
    assert "ana@example.com" not in output


def test_an_example_that_disagrees_exits_1(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(
        project / "policies" / "default.yaml",
        "        expect: pass\n",
        "        expect: violation\n",
    )
    code, output = _test("--project", str(project), "--no-color")
    assert code == 1
    assert "example 2: expected violation, got pass" in output
    assert output.endswith("1 passed, 1 failed, 1 policy without examples\n")
    assert "ana@example.com" not in output


_REFUND_EXAMPLE = """\
    message: Verify the customer's identity before issuing a refund.
    tests:
      - input: {history: {tool_calls: []}}
        expect: violation
"""


def test_every_policy_with_examples_keeps_the_short_summary(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(
        project / "policies" / "default.yaml",
        "    message: Verify the customer's identity before issuing a refund.\n",
        _REFUND_EXAMPLE,
    )
    code, output = _test("--project", str(project), "--no-color")
    assert code == 0, output
    assert "no examples" not in output
    assert output.endswith("3 passed, 0 failed\n")


def test_an_input_name_the_scope_lacks_fails_with_a_hint(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(
        project / "policies" / "default.yaml",
        "    message: Verify the customer's identity before issuing a refund.\n",
        _REFUND_EXAMPLE.replace("{history:", "{histroy:"),
    )
    code, output = _test("--project", str(project), "--no-color")
    assert code == 1
    assert (
        "refund-requires-verification example 1: could not be evaluated: input has 'histroy', "
        "which a tool_call policy does not see; did you mean 'history'?"
    ) in output


def test_several_policies_without_examples_are_counted(tmp_path: Path) -> None:
    project = _project(tmp_path)
    policies = project / "policies" / "default.yaml"
    content = policies.read_text(encoding="utf-8")
    policies.write_text(content[: content.index("    tests:\n")], encoding="utf-8")
    code, output = _test("--project", str(project), "--no-color")
    assert output.endswith("0 passed, 0 failed, 2 policies without examples\n"), output
    assert code == 0


def test_an_evaluation_error_is_a_failed_example(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(
        project / "policies" / "default.yaml",
        'when: "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"',
        'when: "call.args.to > 0"',
    )
    code, output = _test("--project", str(project), "--no-color")
    assert code == 1
    assert "example 1: could not be evaluated:" in output
    assert "example 2: could not be evaluated:" in output
    assert _HIDDEN not in output
    assert "ana@example.com" not in output


def test_configuration_errors_are_reported_and_examples_are_not_run(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    code, output = _test("--project", str(project), "--no-color")
    assert code == 1
    assert "unknown field 'agnet'" in output
    assert "example 1" not in output


def test_built_in_packages_are_listed() -> None:
    result = runner.invoke(app, ["policy", "packages", "--no-color"])
    code, output = result.exit_code, result.output
    assert code == 0, output
    for name in ("pii", "spend", "high-risk", "domains", "hours", "roles"):
        assert name in output.splitlines()
    assert "pii-in-args (block, high):" in output
    assert "123-45-6789" not in output


def test_a_missing_project_exits_2(tmp_path: Path) -> None:
    code, output = _test("--project", str(tmp_path), "--no-color")
    assert code == 2
    assert "no agenttrust.yaml" in output


def test_configuration_errors_in_json_are_the_validate_report(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    code, output = _test("--project", str(project), "--format", "json")
    assert code == 1
    payload = json.loads(output)
    assert payload["ok"] is False
    assert any("unknown field 'agnet'" in issue["message"] for issue in payload["issues"])


_GUIDE_MANIFEST = """\
version: 1
project: guide
agent:
  name: support
  entrypoint: app.main:run
  model: {{provider: anthropic, name: small-model}}
  tools:
    - {{name: lookup_order, risk: low}}
    - {{name: issue_refund, risk: high, side_effects: true}}
    - {{name: send_email, risk: high, side_effects: true}}
policies:
{policies}
"""


def _guide_blocks() -> list[str]:
    return re.findall(r"```yaml\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)


def test_the_policies_guide_examples_pass(tmp_path: Path) -> None:
    sets = [block for block in _guide_blocks() if "policy_set:" in block]
    assert len(sets) == 2
    (tmp_path / "policies").mkdir()
    listed = []
    for number, block in enumerate(sets):
        (tmp_path / "policies" / f"guide-{number}.yaml").write_text(block, encoding="utf-8")
        listed.append(f"  - policies/guide-{number}.yaml")
    (tmp_path / "agenttrust.yaml").write_text(
        _GUIDE_MANIFEST.format(policies="\n".join(listed)), encoding="utf-8"
    )
    code, output = _test("--project", str(tmp_path), "--format", "json")
    assert code == 0, output
    payload = json.loads(output)
    assert payload["untested"] == []
    ids = {item["policy_id"] for item in payload["results"]}
    assert len(ids) == 6


def test_the_approvals_in_the_guide_are_valid_rules() -> None:
    (suite,) = [block for block in _guide_blocks() if "approvals:" in block]
    (case,) = YAML(typ="safe").load(suite)["cases"]
    rules = [ApprovalRule.model_validate(rule) for rule in case["approvals"]]
    assert [rule.decision for rule in rules] == ["approve", "deny"]
