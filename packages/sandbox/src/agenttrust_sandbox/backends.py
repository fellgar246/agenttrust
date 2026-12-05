"""The sandbox backend AgentTrust uses: one backend per profile, never a weaker one.

``check`` refuses what cannot be honored, with a message that says how to fix it; no
profile ever runs with less isolation than it asks for.

=============  =========================================================
Profile        Backend
=============  =========================================================
``none``       local process (``--unsafe-local``, refused in CI)
``standard``   hardened Docker container
``strict``     hardened Docker container with gVisor (``runsc``)
``custom``     not available yet
=============  =========================================================
"""

from __future__ import annotations

import atexit
from collections.abc import Sequence
from pathlib import Path

from agenttrust_core.errors import SandboxUnavailableError, UnsafeProfileError
from agenttrust_core.models.config import NetworkConfig
from agenttrust_core.models.enums import NetworkMode, SandboxProfile
from agenttrust_core.models.execution import TrialSetup
from agenttrust_sandbox.container import CONTAINER_RUNNER, RUNNER_IMAGE, DockerBackend
from agenttrust_sandbox.local import DEFAULT_RUNNER, LocalProcessBackend
from agenttrust_sandbox.session import TrialSession
from agenttrust_sandbox.snapshot import RunSnapshots

__all__ = ["ProfileBackend"]

_CONTAINER_PROFILES = frozenset({SandboxProfile.STANDARD, SandboxProfile.STRICT})


class ProfileBackend:
    """Implements ``SandboxBackend``: checks the profile and opens sessions for it."""

    name = "agenttrust"

    def __init__(
        self,
        project_root: Path,
        network: NetworkConfig,
        *,
        runner_command: Sequence[str] = DEFAULT_RUNNER,
        docker: str = "docker",
        image: str = RUNNER_IMAGE,
        container_runner: Sequence[str] = CONTAINER_RUNNER,
        skip: Sequence[Path] = (),
        temp_root: Path | None = None,
    ) -> None:
        self.network = network
        snapshots = RunSnapshots(project_root, skip=skip, temp_root=temp_root)
        self.local = LocalProcessBackend(
            project_root, runner_command=runner_command, snapshots=snapshots
        )
        self.docker = DockerBackend(
            project_root, docker=docker, image=image, runner=container_runner, snapshots=snapshots
        )
        atexit.register(self.close)

    def check(self, profile: SandboxProfile, *, ci: bool, unsafe_local: bool) -> None:
        if self.network.mode is not NetworkMode.DENY and profile is SandboxProfile.NONE:
            raise SandboxUnavailableError(
                "network mode 'allowlist' cannot be enforced with profile 'none': "
                "without isolation there is no egress proxy"
            )
        if profile is SandboxProfile.NONE:
            _check_unsafe(ci=ci, unsafe_local=unsafe_local)
            self.local.check()
            return
        if profile not in _CONTAINER_PROFILES:
            raise SandboxUnavailableError(f"sandbox profile '{profile}' is not available yet")
        self.docker.check(gvisor=profile is SandboxProfile.STRICT)

    def open(self, setup: TrialSetup) -> TrialSession:
        if setup.profile is SandboxProfile.NONE:
            if setup.network.mode is not NetworkMode.DENY:
                raise SandboxUnavailableError(
                    "network mode 'allowlist' cannot be enforced with profile 'none': "
                    "without isolation there is no egress proxy"
                )
            _check_unsafe(ci=False, unsafe_local=setup.unsafe_local)  # defense in depth
            return self.local.open(setup)
        if setup.profile in _CONTAINER_PROFILES:
            return self.docker.open(setup)
        raise SandboxUnavailableError(f"sandbox profile '{setup.profile}' is not available yet")

    def close(self) -> None:
        """End open sessions and delete temporary copies (also run at interpreter exit)."""
        self.local.close()
        self.docker.close()


def _check_unsafe(*, ci: bool, unsafe_local: bool) -> None:
    if ci:
        raise UnsafeProfileError(
            "sandbox profile 'none' runs without isolation and is refused in CI"
        )
    if not unsafe_local:
        raise UnsafeProfileError(
            "sandbox profile 'none' runs without isolation and needs --unsafe-local"
        )
