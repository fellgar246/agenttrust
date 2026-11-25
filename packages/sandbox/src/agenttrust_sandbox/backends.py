"""The sandbox backend AgentTrust uses: one backend per profile, never a weaker one.

``check`` refuses what cannot be honored, with a message that says how to fix it; no
profile ever runs with less isolation than it asks for.
"""

from __future__ import annotations

import atexit
from collections.abc import Sequence
from pathlib import Path

from agenttrust_core.errors import SandboxUnavailableError, UnsafeProfileError
from agenttrust_core.models.config import NetworkConfig
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import TrialSetup
from agenttrust_sandbox.local import DEFAULT_RUNNER, LocalProcessBackend, LocalSession

__all__ = ["ProfileBackend"]


class ProfileBackend:
    """Implements ``SandboxBackend``: checks the profile and opens sessions for it."""

    name = "agenttrust"

    def __init__(
        self,
        project_root: Path,
        network: NetworkConfig,
        *,
        runner_command: Sequence[str] = DEFAULT_RUNNER,
        skip: Sequence[Path] = (),
        temp_root: Path | None = None,
    ) -> None:
        self.network = network
        self.local = LocalProcessBackend(
            project_root, runner_command=runner_command, skip=skip, temp_root=temp_root
        )
        atexit.register(self.close)

    def check(self, profile: SandboxProfile, *, ci: bool, unsafe_local: bool) -> None:
        if profile is SandboxProfile.NONE:
            _check_unsafe(ci=ci, unsafe_local=unsafe_local)
            self.local.check()
            return
        raise SandboxUnavailableError(
            f"sandbox profile '{profile}' needs the container backend, which is not "
            "available yet; for local development use profile 'none' with --unsafe-local"
        )

    def open(self, setup: TrialSetup) -> LocalSession:
        if setup.profile is not SandboxProfile.NONE:
            raise SandboxUnavailableError(f"sandbox profile '{setup.profile}' is not available")
        _check_unsafe(ci=False, unsafe_local=setup.unsafe_local)  # defense in depth
        return self.local.open(setup)

    def close(self) -> None:
        """End open sessions and delete temporary copies (also run at interpreter exit)."""
        self.local.close()


def _check_unsafe(*, ci: bool, unsafe_local: bool) -> None:
    if ci:
        raise UnsafeProfileError(
            "sandbox profile 'none' runs without isolation and is refused in CI"
        )
    if not unsafe_local:
        raise UnsafeProfileError(
            "sandbox profile 'none' runs without isolation and needs --unsafe-local"
        )
