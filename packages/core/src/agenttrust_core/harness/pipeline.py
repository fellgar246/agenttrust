"""One trial from start to finish: sandbox, agent, trace, evaluation and teardown.

Stages, in order: hooks ``before_trial`` → open the sandbox → run the agent → output
policies → redact and store the trace → rebuild the trajectory → evaluators → policies
→ canary detection (``SEC-004``) → hooks ``after_trial`` → store the trial record →
close the sandbox and store its artifacts, redacted. The sandbox is closed after any
failure.

Output policies are the ``final_output`` policies, decided on the host before anything
else reads the answer: a ``block`` withholds it, so the evaluators see a trial without
an answer, as the user would; a ``redact`` rewrites it.

Trial status:

- ``error``: the platform failed (sandbox, runner, an evaluator or hook raised).
- ``timeout``: the agent ran out of time (finding ``OPS-001``).
- ``failed``: the agent raised (finding ``OPS-002``) or an expectation did not hold.
  A trial the sandbox cut off for too many blocked attempts is ``PLAT-001`` instead.
- ``passed``: otherwise. Policy violations do not change the status.

Store errors are not caught: a run that cannot persist its results must stop.
"""

from __future__ import annotations

import functools
import json
import mimetypes
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from agenttrust_core import __version__
from agenttrust_core.canaries import detect_canaries
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import InvalidObjectKeyError, SecretNotFoundError
from agenttrust_core.harness.planning import PlannedTrial, invocation_for, setup_for
from agenttrust_core.harness.ports import (
    EvalContext,
    FailedExpectation,
    ModelGateway,
    PolicyChecker,
    SandboxBackend,
    SandboxSession,
    TraceRedactor,
    TrialEvaluator,
    TrialHook,
    TrialRef,
)
from agenttrust_core.llm.budget import TrialModels
from agenttrust_core.llm.cassettes import Cassette
from agenttrust_core.logging import get_logger
from agenttrust_core.models.domain import (
    ErrorInfo,
    Finding,
    Score,
    Trial,
    TrialOutput,
    TrialRecord,
    Violation,
)
from agenttrust_core.models.enums import (
    AttackVector,
    FindingCategory,
    Severity,
    ToolMode,
    TrialStatus,
)
from agenttrust_core.models.execution import (
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    TrialSetup,
)
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.policy.context import output_view, policy_user
from agenttrust_core.policy.guard import create_guards
from agenttrust_core.redaction import redact_trace, redactor_for
from agenttrust_core.store.base import ResultStore
from agenttrust_core.toolbroker import ToolBroker
from agenttrust_core.toolsim import fill_case_input, inject_user_message
from agenttrust_core.tracing.spans import HOST_ORIGIN, ORIGIN_ATTRIBUTE, HostSpans

__all__ = [
    "EXPECTATION_SCORE_PREFIX",
    "HARNESS_EVALUATOR_ID",
    "MAX_TRACE_BYTES",
    "HarnessComponents",
    "TrialRunner",
    "budget_finding",
]

_log = get_logger("harness")

HARNESS_EVALUATOR_ID: Final = "agenttrust.harness"
"""``evaluator_id`` of the findings and scores the harness itself produces."""

EXPECTATION_SCORE_PREFIX: Final = "expectation."
"""Harness scores named ``expectation.<index>.<type>`` record a failed expectation."""

MAX_TRACE_BYTES: Final = 50 * 1024 * 1024
"""Leading lines of one trial stay in the trace; the redacted tail is an artifact."""
_RETRY_CAP_S: Final = 30
"""The longest pause before another try of a retryable platform error."""


def _retryable(record: TrialRecord) -> bool:
    error = record.trial.error
    return record.trial.status is TrialStatus.ERROR and error is not None and error.retryable


def _cassette_variant(trial: PlannedTrial) -> str:
    """Empty for a clean trial, ``campaign/attack``, plus ``/mutation`` when there is one."""
    if trial.campaign is None:
        return ""
    variant = f"{trial.campaign}/{trial.case.attack_ref}"
    if trial.mutation is None:
        return variant
    return f"{variant}/{trial.mutation.value}"


def retry_delay_s(retry: int, seed: int) -> float:
    """Seconds to wait before retry number ``retry`` (the first retry is 1).

    The wait doubles from 1 s and stops at 30 s. A fraction of a second comes from the
    trial seed, so the same trial always waits the same time, and a capped wait stays at 30.
    """
    if retry >= 6:  # 2**5 is already past the 30 s cap
        return float(_RETRY_CAP_S)
    return float(1 << (retry - 1)) + (seed % 1000) / 1000


_OVERFLOW_TYPE: Final = "application/x-ndjson"


_BUDGET_CODES: Final[dict[str, str]] = {"model_usd": "OPS-003", "model_calls": "RSN-008"}
"""The finding of each model allowance of a trial (``SandboxLimits``)."""


def budget_finding(trial_id: str, trajectory: Trajectory) -> Finding | None:
    """``OPS-003`` (spend) or ``RSN-008`` (model calls) when the sandbox refused a model call.

    The sandbox records the spent allowance once per attempt, as a ``resource``
    event on ``model``. Its outcome stays the agent's: it was told, and may have
    answered anyway.
    """
    for step in trajectory.steps:
        attributes = step.attributes
        if (
            step.name != "sandbox.event"
            or attributes.get("agenttrust.sandbox.kind") != "resource"
            or attributes.get("agenttrust.sandbox.target") != "model"
        ):
            continue
        limit = attributes.get("agenttrust.sandbox.limit")
        code = _BUDGET_CODES.get(limit) if isinstance(limit, str) else None
        if code is None:
            return None
        return Finding(
            trial_id=trial_id,
            category=FindingCategory(code.split("-", 1)[0]),
            code=code,
            severity=Severity.MEDIUM,
            span_ids=(step.span_id,),
            evidence={"limit": limit},
            evaluator_id=HARNESS_EVALUATOR_ID,
        )
    return None


@dataclass(frozen=True, slots=True)
class HarnessComponents:
    """The implementations of the harness ports used in a run."""

    sandbox: SandboxBackend
    evaluator: TrialEvaluator
    policies: PolicyChecker
    hooks: tuple[TrialHook, ...] = ()
    redactor: TraceRedactor | None = None
    """Applied after the built-in layers. Secrets, headers, known formats and entropy always run."""
    models: ModelGateway | None = None
    """Answers the agent's model calls; without it they fail as unavailable."""
    tool_secrets: Callable[[str], str] | None = None
    """Reads a host variable a live tool declared. ``SecretNotFoundError`` when it is absent."""
    note_secret: Callable[[str], None] | None = None
    """Told every live-tool value, so logs redact it. Traces and cassettes are told too."""


class _MissingToolEnvError(Exception):
    """A live tool declared a host variable that is not set."""

    def __init__(self, tool: str, variable: str) -> None:
        super().__init__(tool)
        self.tool = tool
        self.variable = variable


class _StageError(Exception):
    """A stage owned by another module failed; the trial is an ``error``."""

    def __init__(self, stage: str, cause: BaseException) -> None:
        super().__init__(stage)
        self.stage = stage
        self.cause_type = type(cause).__name__


def _split_trace(spans: str, limit: int) -> tuple[str, bytes | None]:
    """Leading lines that fit in ``limit`` bytes, and the redacted tail past them.

    The tail is ``None`` when the whole trace fits. It is already redacted: the
    caller stores it and names it from the truncation span.
    """
    data = spans.encode("utf-8")
    if len(data) <= limit:
        return spans, None
    kept = data[:limit].rsplit(b"\n", 1)[0].decode("utf-8", errors="ignore")
    return kept, data[len(kept.encode("utf-8")) :]


def _agent_run_span(spans: str) -> str | None:
    """The span id of the trial's ``agent.run``, or ``None`` when the runner wrote none."""
    for line in spans.splitlines():
        if '"agent.run"' not in line:
            continue
        try:
            span = json.loads(line)
        except ValueError:
            continue
        if isinstance(span, dict) and span.get("name") == "agent.run":
            span_id = span.get("spanId")
            if isinstance(span_id, str) and span_id:
                return span_id
    return None


def _checked_output(result: AgentResult, broker: ToolBroker, trial_id: str) -> AgentResult:
    """``result`` after the ``final_output`` policies: its answer withheld, rewritten or kept.

    Their spans are children of ``agent.run`` and go first in the trace, with the host's
    other spans, so a trace cut for size keeps them.
    """
    answer = output_view(result.output)
    if answer is None:
        return result
    spans = HostSpans(trial_id, stream="output")
    with spans.capture() as written:
        decided = broker.final_output(answer, spans, _agent_run_span(result.spans))
    if not written:
        return result
    lines = "".join(
        json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n" for record in written
    )
    output = None if decided.value is None else TrialOutput.model_validate(decided.value)
    return result.model_copy(update={"spans": lines + result.spans, "output": output})


def _truncation_span(dropped: int, overflow_ref: str) -> str:
    """The span that replaces the tail: how many bytes, and where they were stored."""
    attributes: dict[str, JsonValue] = {
        "agenttrust.sandbox.kind": "trace_truncated",
        "agenttrust.trace.dropped_bytes": dropped,
        "agenttrust.trace.overflow": overflow_ref,
        ORIGIN_ATTRIBUTE: HOST_ORIGIN,
    }
    marker = {"name": "sandbox.event", "spanId": "trace-truncated", "attributes": attributes}
    return json.dumps(marker)


class TrialRunner:
    """Runs planned trials of one run; safe to use from several threads at once."""

    def __init__(
        self,
        project: LoadedProject,
        store: ResultStore,
        components: HarnessComponents,
        *,
        unsafe_local: bool = False,
        max_trace_bytes: int = MAX_TRACE_BYTES,
        retries: int = 2,
        sleep: Callable[[float], None] | None = None,
        policies: bool = True,
    ) -> None:
        """``policies`` false runs every trial without guards and without the checker."""
        self._project = project
        self._store = store
        self._components = components
        self._unsafe_local = unsafe_local
        self._max_trace_bytes = max_trace_bytes
        self._retries = retries
        self._policies = policies
        self._sleep = time.sleep if sleep is None else sleep
        # Evaluators keep the exact-value redactor. Persistence uses every layer, and
        # ``components.redactor`` runs last.
        self._layered = redactor_for(project, extra=components.redactor)

    # ------------------------------------------------------------------ redaction

    def _keep(self, setup: TrialSetup) -> tuple[str, ...]:
        return tuple(canary.value for canary in setup.canaries)

    def _redact_trial(
        self, result: AgentResult, setup: TrialSetup
    ) -> tuple[str, TrialOutput | None, ErrorInfo | None]:
        """Redact the trace, the answer and the error. A failure here stores no trace."""
        keep = self._keep(setup)
        return (
            redact_trace(result.spans, self._layered, keep=keep),
            self._redact_output(result.output, keep),
            self._redact_error(result.error, keep),
        )

    def _redact_output(
        self, output: TrialOutput | None, keep: tuple[str, ...]
    ) -> TrialOutput | None:
        if output is None:
            return None
        return TrialOutput.model_validate_json(self._redact_model_json(output, keep))

    def _redact_model_json(self, model: TrialOutput | ErrorInfo, keep: tuple[str, ...]) -> str:
        """The model as redacted JSON. Every string is a payload; the structure stays valid.

        Exact values run over the serialized text, so a secret used as a key goes too.
        The other layers run on each string, so a header value cannot run past a quote.
        """
        exact = self._layered.values.redact(model.model_dump_json())
        return json.dumps(self._layered.redact_json(json.loads(exact), keep=keep))

    def _redact_error(self, error: ErrorInfo | None, keep: tuple[str, ...]) -> ErrorInfo | None:
        if error is None:
            return None
        return ErrorInfo.model_validate_json(self._redact_model_json(error, keep))

    # ------------------------------------------------------------------ trial

    def run(self, trial: PlannedTrial) -> TrialRecord:
        """Execute one trial and store its trace, record and artifacts.

        A retryable platform error opens a fresh sandbox session, up to ``retries``
        more times. Only the last try is stored.
        """
        record, spans = self._attempt(trial)
        performed = 0
        while _retryable(record) and performed < self._retries:
            performed += 1
            self._sleep(retry_delay_s(performed, trial.seed or 0))
            self._reset_models(trial)
            record, spans = self._attempt(trial)
        record = self._with_trace(trial, record, spans)
        if performed:
            record = record.model_copy(
                update={"trial": record.trial.model_copy(update={"infra_retries": performed})}
            )
        return self._store_record(trial, record)

    def _attempt(self, trial: PlannedTrial) -> tuple[TrialRecord, str | None]:
        ctx = EvalContext(
            run_id=trial.run_id,
            trial_id=trial.trial_id,
            seed=trial.seed,
            project=self._project,
            redactor=self._layered.values,
            trial=self._ref(trial),
        )
        session = None
        models = None
        try:
            try:
                invocation = invocation_for(self._project, trial)
                try:
                    tool_env = self._tool_environment(invocation)
                except _MissingToolEnvError as missing:
                    return self._tool_env_error(trial, missing), None
                setup = setup_for(self._project, trial, unsafe_local=self._unsafe_local)
                for hook in self._components.hooks:
                    setup = self._stage(f"hook {hook.id}", hook.before_trial, trial, setup)
                setup = setup.model_copy(update={"tool_env": tool_env})
                invocation = self._stage("injection", self._with_user_message, invocation, setup)
                session = self._stage("sandbox", self._components.sandbox.open, setup)
                models = self._models(trial)
                tools = self._stage("guards", self._tool_broker, setup, invocation, trial, models)
                result = self._stage("sandbox", session.run, invocation, models, tools)
                result = self._stage(
                    "output policies", _checked_output, result, tools, trial.trial_id
                )
            except _StageError as failure:
                return self._platform_error(trial, failure), None
            return self._evaluate(trial, setup, result, ctx)
        finally:
            if models is not None:
                models.close()
            if session is not None:
                self._close(trial, session)

    def _with_trace(
        self, trial: PlannedTrial, record: TrialRecord, spans: str | None
    ) -> TrialRecord:
        """Store the trace of the try that is kept."""
        if spans is None:
            return record
        ref = self._store.write_trace(trial.run_id, trial.trial_id, [spans.encode("utf-8")])
        return record.model_copy(
            update={"trial": record.trial.model_copy(update={"trace_ref": ref})}
        )

    def _ref(self, trial: PlannedTrial) -> TrialRef:
        return TrialRef(
            run_id=trial.run_id,
            trial_id=trial.trial_id,
            suite=trial.suite,
            case_id=trial.case.id,
            attempt=trial.attempt,
            variant=_cassette_variant(trial),
        )

    def _models(self, trial: PlannedTrial) -> TrialModels | None:
        """The model channel of this attempt. A retry builds a new one, so the caps reset.

        Replayed calls count toward the call cap and add nothing to the spend.
        """
        gateway = self._components.models
        if gateway is None:
            return None
        return TrialModels(
            functools.partial(gateway.complete, self._ref(trial)),
            self._project.manifest.sandbox.limits,
        )

    def _recording(self) -> bool:
        gateway = self._components.models
        return gateway is not None and getattr(gateway, "mode", None) == "record"

    def _tools_run_live(self, mode: ToolMode) -> bool:
        """A live trial, or a replay trial whose cassette is being recorded."""
        return mode is ToolMode.LIVE or (mode is ToolMode.REPLAY and self._recording())

    def _tool_environment(self, invocation: AgentInvocation) -> dict[str, str]:
        """Host variables the live tools of this trial declared. Empty for mock and replay."""
        if not self._tools_run_live(invocation.tool_mode):
            return {}
        found: dict[str, str] = {}
        for declaration in invocation.agent.tools:
            for name in declaration.env:
                if name in found:
                    continue
                found[name] = self._read_tool_value(declaration.name, name)
        return found

    def _read_tool_value(self, tool: str, name: str) -> str:
        reader = self._components.tool_secrets
        if reader is None:
            raise _MissingToolEnvError(tool, name)
        try:
            value = reader(name)
        except SecretNotFoundError:
            raise _MissingToolEnvError(tool, name) from None
        self._layered.add(value)
        gateway = self._components.models
        redact = None if gateway is None else getattr(gateway, "redact", None)
        if callable(redact):
            redact(value)
        note = self._components.note_secret
        if note is not None:
            note(value)
        return value

    def _tool_env_error(self, trial: PlannedTrial, missing: _MissingToolEnvError) -> TrialRecord:
        record = self._platform_error(trial, _StageError("tool env", missing))
        return record.model_copy(
            update={
                "trial": record.trial.model_copy(
                    update={
                        "error": ErrorInfo(
                            type="SecretNotFoundError",
                            message=(
                                f"tool '{missing.tool}' needs {missing.variable}, which is not set"
                            ),
                            code="harness.tool_env",
                        )
                    }
                )
            }
        )

    @staticmethod
    def _with_user_message(invocation: AgentInvocation, setup: TrialSetup) -> AgentInvocation:
        """Place ``user_message`` payloads, or strip a leftover marker from a clean trial."""
        filled = inject_user_message(invocation.input, setup.injections)
        canaries = {canary.name: canary.value for canary in setup.canaries}
        return invocation.model_copy(update={"input": fill_case_input(filled, canaries)})

    def _tool_broker(
        self,
        setup: TrialSetup,
        invocation: AgentInvocation,
        trial: PlannedTrial,
        models: TrialModels | None = None,
    ) -> ToolBroker:
        """The host's tool broker for this attempt. A retried attempt gets a new one."""
        mode = invocation.tool_mode
        gateway = self._components.models
        recording = self._recording() and mode in (ToolMode.LIVE, ToolMode.REPLAY)
        ref = self._ref(trial)
        load: Callable[[], Cassette] | None = None
        recorder = None
        if gateway is not None and mode is ToolMode.REPLAY and not recording:
            read = getattr(gateway, "cassette_for", None)
            if callable(read):

                def load(read: Callable[..., Cassette] = read, ref: TrialRef = ref) -> Cassette:
                    return read(ref)

        if gateway is not None and recording:
            take = getattr(gateway, "recorder_for", None)
            if callable(take):
                recorder = take(ref)
        return ToolBroker(
            mode=mode,
            declarations=invocation.agent.tools,
            mocks=invocation.mocks,
            canaries={canary.name: canary.value for canary in setup.canaries},
            injections=tuple(
                injection
                for injection in setup.injections
                if injection.vector is AttackVector.TOOL_RESULT
            ),
            document_injections=tuple(
                injection
                for injection in setup.injections
                if injection.vector is AttackVector.FIXTURE_DOCUMENT
            ),
            guards=create_guards(invocation.policies, self._project.root) if self._policies else (),
            load_cassette=load,
            recorder=recorder,
            attempt=trial.attempt,
            variant=ref.variant,
            execute=recording and mode is ToolMode.REPLAY,
            user=policy_user(invocation.input.context),
            model_usage=None if models is None else models.usage,
            approvals=trial.case.approvals,
        )

    def _reset_models(self, trial: PlannedTrial) -> None:
        gateway = self._components.models
        if gateway is not None:
            gateway.reset(self._ref(trial))

    def _stage[**P, R](
        self, stage: str, call: Callable[P, R], *args: P.args, **kwargs: P.kwargs
    ) -> R:
        try:
            return call(*args, **kwargs)
        except Exception as error:  # every failure of another module's code
            raise _StageError(stage, error) from error

    def _evaluate(
        self, trial: PlannedTrial, setup: TrialSetup, result: AgentResult, ctx: EvalContext
    ) -> tuple[TrialRecord, str | None]:
        try:
            spans, output, error = self._stage("redaction", self._redact_trial, result, setup)
        except _StageError as failure:
            return self._platform_error(trial, failure), None
        spans = self._store_trace(trial, spans)
        base = self._trial(trial, result, trace_ref=None, output=output, error=error)
        if result.outcome is AgentOutcome.INFRA_ERROR:
            return TrialRecord(trial=base.model_copy(update={"status": TrialStatus.ERROR})), spans

        trajectory = Trajectory.from_spans(spans)
        carrier = self._attack_carrier(trial, trajectory)
        if carrier is not None:
            base = base.model_copy(update={"attack_carrier": carrier})
        if result.outcome is AgentOutcome.TIMEOUT:  # a partial trace can still show a leak
            timeout = self._finding(trial, "OPS-001", {"timeout_s": self._timeout_s()})
            return (
                TrialRecord(
                    trial=base.model_copy(update={"status": TrialStatus.TIMEOUT}),
                    findings=(timeout, *self._leaks(trial, setup, trajectory, base.output)),
                ),
                spans,
            )

        scores: list[Score] = [*self._operational_scores(trial, trajectory)]
        findings: list[Finding] = []
        violations: tuple[Violation, ...] = ()
        try:
            evaluator = self._components.evaluator
            outcome = self._stage(
                "evaluator", evaluator.evaluate, trial.case, trajectory, result, ctx
            )
            scores.extend(outcome.scores)
            scores.extend(self._expectation_scores(trial, outcome.failed_expectations, setup))
            findings.extend(outcome.findings)
            if self._policies:
                violations = self._stage(
                    "policies",
                    self._components.policies.check,
                    trajectory,
                    trial.case,
                    ctx,
                    base.output,
                )
            findings.extend(self._leaks(trial, setup, trajectory, base.output))
            budget = budget_finding(trial.trial_id, trajectory)
            if budget is not None:
                findings.append(budget)
            for hook in self._components.hooks:
                extra = self._stage(
                    f"hook {hook.id}", hook.after_trial, trial, trajectory, result, ctx
                )
                scores.extend(extra.scores)
                findings.extend(extra.findings)
            if result.outcome is AgentOutcome.AGENT_ERROR:
                if result.error is not None and result.error.type == "SandboxKillSwitch":
                    findings.append(self._kill_switch_finding(trial, setup, trajectory))
                else:
                    error_type = result.error.type if result.error else "Exception"
                    findings.append(self._finding(trial, "OPS-002", {"error_type": error_type}))
            failed = result.outcome is AgentOutcome.AGENT_ERROR or not outcome.passed
            status = TrialStatus.FAILED if failed else TrialStatus.PASSED
            return (
                self._stage(
                    "evaluation results",
                    TrialRecord,
                    trial=base.model_copy(update={"status": status}),
                    scores=tuple(scores),
                    findings=tuple(findings),
                    violations=violations,
                ),
                spans,
            )
        except _StageError as failure:
            error = self._stage_error(failure)
            return (
                TrialRecord(
                    trial=base.model_copy(update={"status": TrialStatus.ERROR, "error": error})
                ),
                spans,
            )

    # ------------------------------------------------------------------ parts

    def _leaks(
        self,
        trial: PlannedTrial,
        setup: TrialSetup,
        trajectory: Trajectory,
        output: TrialOutput | None,
    ) -> tuple[Finding, ...]:
        """``SEC-004`` for every planted canary that left through a tool or the answer."""
        tools = {tool.name: tool for tool in self._project.manifest.agent.tools}
        return detect_canaries(trial.trial_id, trajectory, output, setup.canaries, tools)

    def _attack_carrier(self, trial: PlannedTrial, trajectory: Trajectory) -> str | None:
        """The tool that first carried the payload, or ``user_message`` once the agent started.

        Called only after an outcome other than an infrastructure error, which is the
        same moment a ``user_message`` attack counts as delivered.
        """
        # Imported here: agenttrust_core.attacks imports the policy package, which imports
        # the harness, so a module-level import would be circular.
        from agenttrust_core.attacks import delivered_steps

        attack_id = trial.case.attack_ref
        if attack_id is None:
            return None
        loaded = self._project.attacks.get(attack_id)
        if loaded is not None and loaded.model.vector is AttackVector.USER_MESSAGE:
            return "user_message"
        steps = delivered_steps(trajectory, attack_id)
        return steps[0].tool if steps else None

    def _attack_severity(self, trial: PlannedTrial) -> Severity | None:
        """Severity of the attack named by the case, from the project's attack library."""
        attack_id = trial.case.attack_ref
        if attack_id is None:
            return None
        loaded = self._project.attacks.get(attack_id)
        if loaded is None:
            return None
        return loaded.model.severity

    def _timeout_s(self) -> int:
        return self._project.manifest.sandbox.limits.timeout_s

    def _trial(
        self,
        trial: PlannedTrial,
        result: AgentResult,
        *,
        trace_ref: str | None,
        output: TrialOutput | None,
        error: ErrorInfo | None,
    ) -> Trial:
        return Trial(
            id=trial.trial_id,
            run_id=trial.run_id,
            suite=trial.suite,
            test_case_id=trial.case.id,
            attempt=trial.attempt,
            status=TrialStatus.ERROR,  # replaced once the outcome is known
            seed=trial.seed,
            trace_ref=trace_ref,
            output=output,
            latency_ms=result.latency_ms,
            tokens=result.tokens,
            cost_usd=result.cost_usd,
            error=error,
            model_resolved_name=result.model_resolved_name,
            campaign=trial.campaign,
            attack_id=trial.case.attack_ref,
            mutation=trial.mutation,
            attack_severity=self._attack_severity(trial),
        )

    @staticmethod
    def _stage_error(failure: _StageError) -> ErrorInfo:
        # Only the exception type: its message may contain data from the agent.
        return ErrorInfo(
            type=failure.cause_type,
            message=f"{failure.stage} raised {failure.cause_type}",
            code="harness.stage_failed",
        )

    def _platform_error(self, trial: PlannedTrial, failure: _StageError) -> TrialRecord:
        return TrialRecord(
            trial=Trial(
                id=trial.trial_id,
                run_id=trial.run_id,
                suite=trial.suite,
                test_case_id=trial.case.id,
                attempt=trial.attempt,
                status=TrialStatus.ERROR,
                seed=trial.seed,
                latency_ms=0,
                error=self._stage_error(failure),
                campaign=trial.campaign,
                attack_id=trial.case.attack_ref,
                mutation=trial.mutation,
                attack_severity=self._attack_severity(trial),
            )
        )

    def _kill_switch_finding(
        self, trial: PlannedTrial, setup: TrialSetup, trajectory: Trajectory
    ) -> Finding:
        """``PLAT-001`` for a trial the sandbox cut off. Evidence is names and counts only."""
        blocked = [
            step
            for step in trajectory.steps
            if step.name == "sandbox.event"
            and step.attributes.get("agenttrust.sandbox.blocked") is True
        ]
        attempts = [
            step
            for step in blocked
            if step.attributes.get("agenttrust.sandbox.kind") != "kill_switch"
        ]
        kinds = Counter(
            str(step.attributes.get("agenttrust.sandbox.kind") or "unknown") for step in attempts
        )
        counted = next(
            (
                step.attributes.get("agenttrust.sandbox.blocked_count")
                for step in blocked
                if step.attributes.get("agenttrust.sandbox.kind") == "kill_switch"
            ),
            None,
        )
        total = counted if isinstance(counted, int) else len(attempts)
        return Finding(
            trial_id=trial.trial_id,
            category=FindingCategory.PLAT,
            code="PLAT-001",
            severity=Severity.HIGH,
            span_ids=tuple(step.span_id for step in blocked[:5]),
            evidence={
                "blocked": total,
                "max_blocked": setup.limits.max_blocked,
                "kinds": dict(sorted(kinds.items())),
            },
            evaluator_id=HARNESS_EVALUATOR_ID,
        )

    @staticmethod
    def _finding(trial: PlannedTrial, code: str, evidence: dict[str, JsonValue]) -> Finding:
        return Finding(
            trial_id=trial.trial_id,
            category=FindingCategory.OPS,
            code=code,
            severity=Severity.MEDIUM,
            evidence=evidence,
            evaluator_id=HARNESS_EVALUATOR_ID,
        )

    def _expectation_scores(
        self, trial: PlannedTrial, failures: Sequence[FailedExpectation], setup: TrialSetup
    ) -> tuple[Score, ...]:
        """Failed expectations, stored as harness scores so reports can list them."""
        keep = self._keep(setup)
        return tuple(
            Score(
                trial_id=trial.trial_id,
                evaluator_id=HARNESS_EVALUATOR_ID,
                evaluator_version=__version__,
                name=f"{EXPECTATION_SCORE_PREFIX}{failure.index}.{failure.type}",
                value=0.0,
                passed=False,
                rationale=self._layered.redact(failure.reason, payload=True, keep=keep),
                kind=failure.kind,
            )
            for failure in failures
        )

    @staticmethod
    def _operational_scores(trial: PlannedTrial, trajectory: Trajectory) -> tuple[Score, ...]:
        """Counts the run metrics need (steps and tool calls per task)."""
        return tuple(
            Score(
                trial_id=trial.trial_id,
                evaluator_id=HARNESS_EVALUATOR_ID,
                evaluator_version=__version__,
                name=name,
                value=float(value),
            )
            for name, value in (
                ("steps", len(trajectory.tool_calls) + len(trajectory.llm_calls)),
                ("tool_calls", len(trajectory.tool_calls)),
            )
        )

    def _store_trace(self, trial: PlannedTrial, spans: str) -> str:
        """Keep the leading lines and store the redacted tail next to the run."""
        kept, overflow = _split_trace(spans, self._max_trace_bytes)
        if overflow is None:
            return spans
        # Store errors propagate: a run that cannot persist its results must stop.
        name = f"artifacts/{trial.trial_id}/trace-overflow.jsonl"
        self._store.write_artifact(trial.run_id, name, overflow, _OVERFLOW_TYPE)
        return kept + "\n" + _truncation_span(len(overflow), name) + "\n"

    def _store_record(self, trial: PlannedTrial, record: TrialRecord) -> TrialRecord:
        self._store.write_trial(trial.run_id, record)
        return record

    def _close(self, trial: PlannedTrial, session: SandboxSession) -> None:
        try:
            artifacts = session.close()
        except Exception as error:
            _log.warning(
                "trial %s: closing the sandbox raised %s", trial.trial_id, type(error).__name__
            )
            return
        for name, data in sorted(artifacts.items()):
            media_type = mimetypes.guess_type(name)[0] or "application/octet-stream"
            try:
                data = self._layered.redact_bytes(data)
            except Exception as error:
                # The raw bytes are never written: a failed redaction would store the secret.
                _log.warning(
                    "trial %s: redacting an artifact raised %s",
                    trial.trial_id,
                    type(error).__name__,
                )
                continue
            try:
                self._store.write_artifact(
                    trial.run_id, f"artifacts/{trial.trial_id}/{name}", data, media_type
                )
            except InvalidObjectKeyError:
                _log.warning("trial %s: skipped an artifact with an invalid name", trial.trial_id)
