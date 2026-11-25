"""``python -m agenttrust_sandbox.images build [--tag TAG]``: build the runner image."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from agenttrust_sandbox.container import RUNNER_IMAGE
from agenttrust_sandbox.images import ImageBuildError, build_runner_image, find_workspace


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agenttrust_sandbox.images")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="build the runner image from this workspace")
    build.add_argument("--tag", default=RUNNER_IMAGE, help=f"image tag (default {RUNNER_IMAGE})")
    args = parser.parse_args(argv)
    try:
        workspace = find_workspace(Path.cwd())
        with tempfile.TemporaryDirectory(prefix="agenttrust-image-") as context:
            print(f"building {args.tag} from {workspace}")
            build_runner_image(Path(context), workspace=workspace, tag=args.tag)
    except ImageBuildError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"built {args.tag}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
