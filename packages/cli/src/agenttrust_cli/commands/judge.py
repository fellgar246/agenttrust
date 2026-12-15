"""``agenttrust judge``: label trials and calibrate a judge against those labels."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from agenttrust_cli.commands.run import gateway_mode, judge_service
from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_core.config import FileKind, LoadOptions, ValidateReport, load_file
from agenttrust_core.config.interpolation import ResolveMode
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import CassetteLockError
from agenttrust_core.judges.calibrate import CalibrationRun, run_calibration
from agenttrust_core.judges.dataset import (
    calibration_suite,
    default_labels_path,
    label_issues,
    project_redactor,
    redacted_trial,
    set_example_verdict,
)
from agenttrust_core.llm.lock import check_lock, update_lock, verify_lock
from agenttrust_core.models.config.calibration import CalibrationLabelsFile, ShownTrial
from agenttrust_core.models.config.rubric import RubricFile
from agenttrust_core.models.enums import ModelMode
from agenttrust_core.store import open_local_store

__all__ = ["calibrate", "judge_app", "label"]

judge_app = typer.Typer(
    name="judge",
    help=text("judge.help"),
    no_args_is_help=True,
    add_completion=False,
)


def _number(value: float) -> str:
    return f"{value:.3f}"


def _accuracy(result: CalibrationRun) -> str:
    if result.accuracy is None:
        return "none"
    return _number(result.accuracy)


def _state(result: CalibrationRun) -> str:
    record = result.record
    if record.reason is None:
        return record.state
    return f"{record.state} ({record.reason})"


def _print_result(console: Console, result: CalibrationRun) -> None:
    record = result.record
    examples = 0 if record.examples is None else record.examples
    if record.kappa is None or record.ci_low is None or record.ci_high is None:
        console.print(
            text(
                "judge.calibrate.no_kappa",
                accuracy=_accuracy(result),
                examples=examples,
                state=_state(result),
            )
        )
    else:
        console.print(
            text(
                "judge.calibrate.result",
                kappa=_number(record.kappa),
                low=_number(record.ci_low),
                high=_number(record.ci_high),
                accuracy=_accuracy(result),
                examples=examples,
                state=_state(result),
            )
        )
    for example, reason in result.unanswered:
        console.print(text("judge.calibrate.unanswered", example=example, reason=reason))
    for example in result.unlabeled:
        console.print(text("judge.calibrate.unlabeled", example=example))
    console.print(text("judge.calibrate.wrote", id=record.id))


def _labels_path(root: Path, rubric: str, labels: Path | None) -> str | None:
    """The label file relative to the project, or ``None`` when it is outside the project."""
    if labels is None:
        return default_labels_path(rubric)
    absolute = labels if labels.is_absolute() else Path.cwd() / labels
    try:
        return absolute.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def _load_labels(
    project: LoadedProject, relative: str, resolve: ResolveMode
) -> tuple[CalibrationLabelsFile | None, ValidateReport | None]:
    """The dataset, a report of its errors, or neither when the file is missing."""
    loaded = project.calibrations.get(relative)
    if loaded is not None:
        return loaded.model, None
    path = project.root / relative
    if not path.is_file():
        return None, None
    model, issues = load_file(
        path, FileKind.CALIBRATION, root=project.root, options=LoadOptions(resolve=resolve)
    )
    if not isinstance(model, CalibrationLabelsFile):
        return None, ValidateReport.from_issues(issues, files=1)
    extra = label_issues(project, relative, model)
    if extra:
        return None, ValidateReport.from_issues((*issues, *extra), files=1)
    return model, None


def _config(errors: Console, message: str, hint: str | None = None) -> typer.Exit:
    errors.print(message)
    if hint is not None:
        errors.print(hint)
    return typer.Exit(EXIT_ERRORS)


def _existing_cassettes(
    directory: Path, rubric: str, labels: CalibrationLabelsFile
) -> tuple[str, ...]:
    suite = calibration_suite(rubric)
    found: list[str] = []
    for example in labels.examples:
        relative = f"judges/{suite}/{example.id}.jsonl"
        if (directory / relative).is_file():
            found.append(relative)
    return tuple(found)


@judge_app.command(
    "calibrate", help=text("judge.calibrate.help"), epilog=examples("judge.calibrate")
)
def calibrate(
    rubric: Annotated[str, typer.Argument(help=text("judge.calibrate.rubric"))],
    judge: Annotated[str, typer.Option("--judge", help=text("judge.calibrate.judge"))] = "default",
    labels: Annotated[
        Path | None,
        typer.Option("--labels", help=text("judge.calibrate.labels"), show_default=False),
    ] = None,
    record: Annotated[bool, typer.Option("--record", help=text("judge.calibrate.record"))] = False,
    model_mode: Annotated[
        ModelMode | None,
        typer.Option("--model-mode", help=text("judge.calibrate.model_mode"), show_default=False),
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Score the labels with the judge and store the calibration."""
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, mode, errors)
    report = ValidateReport.from_issues(result.issues, files=len(result.files))
    if result.project is None:
        print_issues(report, root, errors)
        raise typer.Exit(EXIT_ERRORS)
    if result.issues:
        print_issues(report, root, errors)
    loaded = result.project
    if rubric not in loaded.rubrics:
        raise _config(errors, text("judge.calibrate.unknown_rubric", rubric=rubric))
    if judge not in loaded.manifest.judges:
        raise _config(errors, text("judge.calibrate.unknown_judge", judge=judge))
    relative = _labels_path(root, rubric, labels)
    if relative is None:
        raise _config(errors, text("judge.calibrate.labels_outside"))
    dataset, label_report = _load_labels(loaded, relative, mode)
    if label_report is not None:
        print_issues(label_report, root, errors)
        raise typer.Exit(EXIT_ERRORS)
    if dataset is None:
        raise _config(
            errors,
            text("judge.calibrate.labels_missing", path=relative),
            text("judge.calibrate.labels_missing.hint"),
        )
    if dataset.rubric != rubric:
        raise _config(
            errors,
            text(
                "judge.calibrate.wrong_rubric",
                path=relative,
                found=dataset.rubric,
                rubric=rubric,
            ),
        )
    models = gateway_mode(loaded, record=record, model_mode=model_mode, errors=errors)
    directory = loaded.root / loaded.manifest.defaults.cassettes
    relatives = _existing_cassettes(directory, rubric, dataset)
    try:
        if models == "replay" and relatives:
            verify_lock(directory, relatives)
        elif models == "record":
            check_lock(directory)
    except CassetteLockError as error:
        raise fail(errors, str(error)) from None
    store = open_local_store(root)
    judges = judge_service(loaded, models, seed=0, store=store)
    calibration = run_calibration(
        judges, loaded, rubric, dataset, judge=judge, redactor=project_redactor(loaded)
    )
    store.write_judge_calibration(calibration.record)
    if models == "record":
        update_lock(directory, judges.write_cassettes())
    _print_result(make_console(no_color=no_color), calibration)
    raise typer.Exit(EXIT_OK)


_ANSWERS = {
    "p": "pass",
    "pass": "pass",
    "y": "pass",
    "yes": "pass",
    "f": "fail",
    "fail": "fail",
    "n": "fail",
    "no": "fail",
    "s": "skip",
    "skip": "skip",
    "q": "quit",
    "quit": "quit",
}


def _verdict(answer: str) -> str | None:
    return _ANSWERS.get(answer.strip().lower())


def _chosen_labels(
    errors: Console, project: LoadedProject, rubric: str | None, labels: Path | None
) -> str | None:
    """The label file to edit, or ``None`` after the error has been printed."""
    if rubric is None and labels is None:
        paths = tuple(project.calibrations)
        if len(paths) == 1:
            return paths[0]
        if not paths:
            errors.print(text("judge.label.none"))
        else:
            errors.print(text("judge.label.which"))
            for path in paths:
                errors.print(text("judge.label.which.item", path=path))
        return None
    relative = _labels_path(project.root, rubric or "", labels)
    if relative is None:
        errors.print(text("judge.calibrate.labels_outside"))
        return None
    return relative


def _show_example(
    console: Console, rubric: RubricFile, trial: ShownTrial, example_id: str, index: int, total: int
) -> None:
    console.print(text("judge.label.example", id=example_id, index=index, total=total))
    console.print(text("judge.label.criteria"))
    for criterion in rubric.criteria:
        console.print(text("judge.label.criterion", id=criterion.id, question=criterion.question))
    console.print(text("judge.label.trial"))
    console.print(
        json.dumps(trial.model_dump(mode="json", exclude_none=True), indent=2, sort_keys=True)
    )


def _ask(console: Console) -> str | None:
    """``pass``, ``fail`` or ``skip``. ``None`` means stop, including end of input."""
    while True:
        try:
            answer = typer.prompt(text("judge.label.prompt"))
        except (typer.Abort, EOFError, KeyboardInterrupt):
            return None
        verdict = _verdict(answer)
        if verdict is None:
            console.print(text("judge.label.again"))
            continue
        if verdict == "quit":
            return None
        return verdict


def _label_pending(
    console: Console,
    project: LoadedProject,
    dataset: CalibrationLabelsFile,
    relative: str,
    rubric: RubricFile,
) -> None:
    pending = tuple(example for example in dataset.examples if example.passed is None)
    if not pending:
        console.print(text("judge.label.done"))
        return
    redactor = project_redactor(project)
    path = project.root / relative
    source = path.read_text(encoding="utf-8")
    total = len(pending)
    skipped = 0
    for index, example in enumerate(pending, start=1):
        shown = redacted_trial(example.trial, redactor)
        _show_example(console, rubric, shown, example.id, index, total)
        verdict = _ask(console)
        if verdict is None:
            console.print(text("judge.label.quit", remaining=skipped + total - index + 1))
            return
        if verdict == "skip":
            skipped += 1
            console.print(text("judge.label.skipped", id=example.id))
            continue
        source = set_example_verdict(source, example.id, verdict == "pass")
        path.write_text(source, encoding="utf-8")
        console.print(text("judge.label.saved", id=example.id, verdict=verdict))
    if skipped:
        console.print(text("judge.label.left", count=skipped))
        return
    console.print(text("judge.label.done"))


@judge_app.command("label", help=text("judge.label.help"), epilog=examples("judge.label"))
def label(
    rubric: Annotated[str | None, typer.Argument(help=text("judge.label.rubric"))] = None,
    labels: Annotated[
        Path | None,
        typer.Option("--labels", help=text("judge.calibrate.labels"), show_default=False),
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Ask for a verdict on each example that does not have one, and save it."""
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    console = make_console(no_color=no_color)
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, mode, errors)
    report = ValidateReport.from_issues(result.issues, files=len(result.files))
    if result.project is None:
        print_issues(report, root, errors)
        raise typer.Exit(EXIT_ERRORS)
    if result.issues:
        print_issues(report, root, errors)
    loaded = result.project
    if rubric is not None and rubric not in loaded.rubrics:
        raise _config(errors, text("judge.calibrate.unknown_rubric", rubric=rubric))
    relative = _chosen_labels(errors, loaded, rubric, labels)
    if relative is None:
        raise typer.Exit(EXIT_ERRORS)
    dataset, label_report = _load_labels(loaded, relative, mode)
    if label_report is not None:
        print_issues(label_report, root, errors)
        raise typer.Exit(EXIT_ERRORS)
    if dataset is None:
        raise _config(
            errors,
            text("judge.calibrate.labels_missing", path=relative),
            text("judge.calibrate.labels_missing.hint"),
        )
    if rubric is not None and dataset.rubric != rubric:
        raise _config(
            errors,
            text(
                "judge.calibrate.wrong_rubric",
                path=relative,
                found=dataset.rubric,
                rubric=rubric,
            ),
        )
    _label_pending(console, loaded, dataset, relative, loaded.rubrics[dataset.rubric].model)
    raise typer.Exit(EXIT_OK)
