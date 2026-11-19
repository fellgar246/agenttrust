"""``python -m agenttrust_core.schemas export [--check] [--out DIR]``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from agenttrust_core.schemas.export import SchemaDrift, check_schemas, export_schemas

_COMMAND = "python -m agenttrust_core.schemas export"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agenttrust_core.schemas",
        description="Generate the AgentTrust JSON Schemas from the models.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="write the schemas (or check them)")
    export.add_argument(
        "--out",
        type=Path,
        default=Path("schemas"),
        help="output directory (default: ./schemas)",
    )
    export.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if the schemas in --out differ from the models",
    )
    return parser


def _print_unexpected(drift: Sequence[SchemaDrift]) -> None:
    for item in drift:
        if item.reason == "unexpected":
            print(f"  unexpected: {item.path} (not generated; remove it if obsolete)")


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    out_dir: Path = args.out

    if args.check:
        drift = check_schemas(out_dir)
        if not drift:
            print(f"schemas in {out_dir}/ are up to date")
            return 0
        print(f"schemas in {out_dir}/ differ from the models:")
        for item in drift:
            print(f"  {item.reason}: {item.path}")
        print(f"run '{_COMMAND}' to update them")
        return 1

    drift = export_schemas(out_dir)
    written = [item for item in drift if item.reason != "unexpected"]
    for item in written:
        print(f"  wrote: {item.path}")
    _print_unexpected(drift)
    print(f"{len(written)} schema(s) updated in {out_dir}/")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
