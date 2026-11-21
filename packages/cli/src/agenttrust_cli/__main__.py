"""``python -m agenttrust_cli`` runs the ``agenttrust`` command."""

from agenttrust_cli.main import app

if __name__ == "__main__":  # pragma: no cover - exercised in a subprocess by the e2e tests
    app(prog_name="agenttrust")
