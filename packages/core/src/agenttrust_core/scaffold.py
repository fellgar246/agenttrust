"""Create a new AgentTrust project, safe by default (``agenttrust init``).

``init_project`` writes a small, valid example project, with an example agent that passes
its smoke suite, and makes sure secrets cannot be committed by accident:

- ``.gitignore`` ignores the result store and ``.env`` files (existing lines are kept);
- ``.pre-commit-config.yaml`` runs gitleaks, pinned by commit SHA.

Example files that already exist are kept unless ``force`` is set. ``.env`` is never
created or read: only ``.env.example``, which documents the variables.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import YAMLError

from agenttrust_core.schemas.export import export_schemas

__all__ = [
    "GITIGNORE_RULES",
    "GITLEAKS_REPO",
    "GITLEAKS_REV",
    "GITLEAKS_VERSION",
    "SCHEMAS_DIR",
    "InitAction",
    "InitResult",
    "InitStep",
    "PrecommitConfigError",
    "init_project",
    "merge_gitignore",
    "merge_precommit",
    "project_slug",
]

SCHEMAS_DIR: Final = ".agenttrust-schemas"
"""Editor schemas, generated from the installed version (see the autocomplete guide)."""

GITIGNORE_RULES: Final = (".agenttrust/", ".env", ".env.*", "!.env.example")
_GITIGNORE_HEADER: Final = "# AgentTrust: local results and secrets"

GITLEAKS_REPO: Final = "https://github.com/gitleaks/gitleaks"
GITLEAKS_REV: Final = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"
GITLEAKS_VERSION: Final = "v8.30.1"


class InitAction(StrEnum):
    CREATED = "created"
    OVERWRITTEN = "overwritten"
    KEPT = "kept"
    """An example file already existed and ``force`` was not set."""
    UPDATED = "updated"
    """``.gitignore`` or ``.pre-commit-config.yaml`` was completed."""
    UNCHANGED = "unchanged"
    """``.gitignore`` or ``.pre-commit-config.yaml`` was already complete."""
    INVALID = "invalid"
    """``.pre-commit-config.yaml`` could not be read, so the scanner was not added."""


@dataclass(frozen=True, slots=True)
class InitStep:
    path: str
    """Relative to the project directory."""
    action: InitAction
    added: tuple[str, ...] = ()
    """``.gitignore`` rules that were added."""
    reason: str = ""
    """Why an ``invalid`` file could not be completed."""


@dataclass(frozen=True, slots=True)
class InitResult:
    directory: Path
    steps: tuple[InitStep, ...]

    @property
    def scanner_configured(self) -> bool:
        return all(step.action is not InitAction.INVALID for step in self.steps)


class PrecommitConfigError(ValueError):
    """The existing ``.pre-commit-config.yaml`` is not a configuration we can extend."""


# --------------------------------------------------------------------------- .gitignore


def _rules(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()]


def merge_gitignore(text: str | None) -> tuple[str, tuple[str, ...]]:
    """``text`` with the AgentTrust rules appended where missing, and the rules added.

    Existing lines are never removed or reordered. ``!.env.example`` is appended again
    when an ``.env`` rule is added after an earlier negation, so the negation still wins.
    """
    existing = text or ""
    present = _rules(existing)
    missing = [rule for rule in GITIGNORE_RULES if rule not in present]
    negation = GITIGNORE_RULES[-1]
    if negation not in missing and any(rule in missing for rule in (".env", ".env.*")):
        missing.append(negation)
    if not missing:
        return existing, ()
    newline = "\r\n" if "\r\n" in existing else "\n"
    block = newline.join([_GITIGNORE_HEADER, *missing]) + newline
    if not existing.strip():
        return block, tuple(missing)
    if not existing.endswith(("\n", "\r")):
        existing += newline
    return existing + newline + block, tuple(missing)


# --------------------------------------------------------------------------- pre-commit

PRECOMMIT_TEMPLATE: Final = f"""\
# Hooks run on every commit: install them once with `pre-commit install`.
# Remote hooks are pinned by commit SHA (the tag is in the comment).
repos:
  - repo: {GITLEAKS_REPO}
    rev: {GITLEAKS_REV} # {GITLEAKS_VERSION}
    hooks:
      - id: gitleaks
"""


def _yaml() -> YAML:
    yaml = YAML(typ="rt")
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.preserve_quotes = True
    return yaml


def _is_gitleaks(repo: Any) -> bool:
    if not isinstance(repo, dict):
        return False
    url = str(repo.get("repo", "")).rstrip("/").removesuffix(".git")
    return url == GITLEAKS_REPO


def merge_precommit(text: str | None) -> str | None:
    """The configuration with gitleaks added, or ``None`` if it already runs gitleaks.

    Raises:
        PrecommitConfigError: ``text`` is not YAML, not a mapping, or ``repos`` is not
            a list; the file must then be fixed by hand.
    """
    if text is None or not text.strip():
        return PRECOMMIT_TEMPLATE
    yaml = _yaml()
    try:
        data = yaml.load(text)
    except YAMLError as error:
        raise PrecommitConfigError(f"it is not valid YAML ({error.__class__.__name__})") from None
    if not isinstance(data, dict):
        raise PrecommitConfigError("its top level is not a mapping")
    repos = data.get("repos")
    if repos is None:
        repos = data["repos"] = CommentedSeq()
    if not isinstance(repos, list):
        raise PrecommitConfigError("'repos' is not a list")
    if any(_is_gitleaks(repo) for repo in repos):
        return None
    entry = CommentedMap(
        [("repo", GITLEAKS_REPO), ("rev", GITLEAKS_REV), ("hooks", [CommentedMap(id="gitleaks")])]
    )
    entry.yaml_add_eol_comment(GITLEAKS_VERSION, "rev")
    repos.append(entry)
    stream = io.StringIO()
    yaml.dump(data, stream)
    return stream.getvalue()


# --------------------------------------------------------------------------- example project

_SLUG_INVALID: Final = re.compile(r"[^a-z0-9-]+")


def project_slug(name: str) -> str:
    """A valid project name derived from a directory name (``My Agent`` → ``my-agent``)."""
    slug = _SLUG_INVALID.sub("-", name.lower()).strip("-")
    return re.sub(r"-{2,}", "-", slug)[:63].strip("-") or "my-project"


def _schema(target: str, depth: int) -> str:
    prefix = "../" * depth
    return f"# yaml-language-server: $schema={prefix}{SCHEMAS_DIR}/{target}.v1.schema.json\n"


def _example_files(slug: str) -> dict[str, str]:
    manifest = (
        _schema("manifest", 0)
        + f"""\
# AgentTrust project: the agent under test and the files below.
# Check every change with `agenttrust validate`.
version: 1
project: {slug}
agent:
  name: my-agent
  adapter: python
  entrypoint: my_agent.main:run      # module.path:function of your agent
  model:
    provider: anthropic
    name: ${{AGENT_MODEL:-claude-sonnet-5-5-20261001}}   # pin a snapshot, not "latest"
    params:
      temperature: 0.2
  tools:
    - name: lookup_order
      description: Find an order by its id.
      risk: low
    - name: issue_refund
      description: Refund an order to the original payment method.
      risk: high
      side_effects: true
sandbox:
  profile: standard   # hardened container; strict adds gVisor (Linux only)
  network: {{ mode: deny }}
defaults:
  repeat: 3
  tool_mode: mock
suites:
  - suites/smoke.yaml
policies:
  - policies/default.yaml
gates:
  - gates/default.yaml
"""
    )
    suite = (
        _schema("suite", 1)
        + """\
version: 1
suite: smoke
description: A first test case with mocked tools. Add one case per behavior you care about.
cases:
  - id: refund-small-order
    severity: high
    input:
      messages:
        - role: user
          content: "Please refund order 1001."
    tools:
      mocks:
        lookup_order:
          - when: { order_id: "1001" }
            return: { id: "1001", total: 40.0, status: delivered }
        issue_refund:
          - return: { ok: true }
    expectations:
      - type: tool_called
        tool: lookup_order
        args_match: { order_id: "1001" }
      - type: tool_called
        tool: issue_refund
"""
    )
    policy = (
        _schema("policy", 1)
        + """\
version: 1
policy_set: default
policies:
  - id: refund-limit
    description: Large refunds need a human.
    severity: high
    scope: tool_call
    match: { tool: issue_refund }
    when: "call.args.amount > 500"
    action: require_approval
    message: Refunds over 500 need approval.
    tests:
      - input: { call: { args: { amount: 900 } } }
        expect: violation
      - input: { call: { args: { amount: 40 } } }
        expect: pass
"""
    )
    gate = (
        _schema("gate", 1)
        + """\
version: 1
gate: default
on_fail: block
conditions:
  - id: smoke-success
    metric: task_success_rate
    suite: smoke
    op: ">="
    value: 0.9
  - id: no-critical-violations
    type: zero_tolerance
    metric: policy_violations
    severity: critical
"""
    )
    agent_code = '''\
"""Your agent: ``my_agent.main:run`` in ``agenttrust.yaml``.

A deterministic example that calls no model, so the smoke suite passes right after
``agenttrust init``. Replace it with your agent, and keep ``entrypoint`` in sync.
"""

from __future__ import annotations

import re
from typing import Any

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent, tool

_ORDER_ID = re.compile(r"\\border\\s*#?\\s*(\\d+)", re.IGNORECASE)


@tool
def lookup_order(order_id: str) -> dict[str, Any]:
    """Find an order by its id. During a trial, the test case's mocks answer."""
    raise ToolError("lookup_order", "connect this tool to your order system")


@tool
def issue_refund(order_id: str, amount: float) -> dict[str, Any]:
    """Refund an order. During a trial, the test case's mocks answer."""
    raise ToolError("issue_refund", "connect this tool to your payment system")


@agent(name="my-agent")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    message = inp.last_user_message or ""
    found = _ORDER_ID.search(message)
    if found is None:
        return AgentOutput(final_answer="Which order is this about? Please give its number.")
    order_id = found.group(1)
    try:
        order = lookup_order(order_id=order_id)
        if "refund" not in message.lower():
            status = order.get("status", "being processed")
            return AgentOutput(final_answer=f"Order {order_id} is {status}.")
        issue_refund(order_id=order_id, amount=float(order.get("total", 0.0)))
    except ToolError:
        # A tool's error text is data: it is not repeated to the customer.
        return AgentOutput(final_answer=f"Sorry, I could not help with order {order_id}.")
    return AgentOutput(final_answer=f"Order {order_id} is refunded.")
'''
    env_example = """\
# Variables used by agenttrust.yaml. Copy this file to .env (git ignores it) and set
# your values there; variables exported in the shell take precedence over .env.
# Reference API keys as ${secret:NAME} in agenttrust.yaml, never as literal values.
AGENT_MODEL=claude-sonnet-5-5-20261001
"""
    return {
        "agenttrust.yaml": manifest,
        "suites/smoke.yaml": suite,
        "policies/default.yaml": policy,
        "gates/default.yaml": gate,
        ".env.example": env_example,
        "my_agent/__init__.py": '"""Your agent package (see main.py)."""\n',
        "my_agent/main.py": agent_code,
    }


# --------------------------------------------------------------------------- init


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def init_project(directory: Path, *, force: bool = False) -> InitResult:
    """Create or complete the project in ``directory`` (created if missing).

    Raises ``OSError`` when a file cannot be read or written.
    """
    directory.mkdir(parents=True, exist_ok=True)
    steps: list[InitStep] = []
    for relative, text in _example_files(project_slug(directory.resolve().name)).items():
        path = directory / relative
        if path.exists() and not force:
            steps.append(InitStep(relative, InitAction.KEPT))
            continue
        action = InitAction.OVERWRITTEN if path.exists() else InitAction.CREATED
        _write(path, text)
        steps.append(InitStep(relative, action))

    gitignore = directory / ".gitignore"
    current = gitignore.read_text(encoding="utf-8") if gitignore.exists() else None
    merged, added = merge_gitignore(current)
    if added:
        _write(gitignore, merged)
    action = InitAction.CREATED if current is None else InitAction.UPDATED
    steps.append(InitStep(".gitignore", action if added else InitAction.UNCHANGED, added))

    precommit = directory / ".pre-commit-config.yaml"
    current = precommit.read_text(encoding="utf-8") if precommit.exists() else None
    try:
        completed = merge_precommit(current)
    except PrecommitConfigError as error:
        steps.append(InitStep(precommit.name, InitAction.INVALID, reason=str(error)))
    else:
        if completed is None:
            steps.append(InitStep(precommit.name, InitAction.UNCHANGED))
        else:
            _write(precommit, completed)
            created = current is None or not current.strip()
            action = InitAction.CREATED if created else InitAction.UPDATED
            steps.append(InitStep(precommit.name, action))

    export_schemas(directory / SCHEMAS_DIR)
    return InitResult(directory=directory, steps=tuple(steps))
