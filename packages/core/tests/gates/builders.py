"""Small projects and gates for gate tests."""

from __future__ import annotations

from pathlib import Path

from agenttrust_core.config.hashing import HashKind, ProjectHashes, config_hash
from agenttrust_core.config.project import LoadedFile, LoadedProject
from agenttrust_core.models.config import AgentConfig, GateFile, ModelConfig, ProjectManifest

__all__ = ["load_gate", "project_for"]


def project_for(*gates: GateFile, name: str = "demo") -> LoadedProject:
    """A project whose only content is ``gates``, hashed the way a real load would."""
    loaded = {
        gate.gate: LoadedFile(
            path=f"gates/{gate.gate}.yaml",
            sha256="sha256:" + "ab" * 32,
            model=gate,
        )
        for gate in gates
    }
    return LoadedProject(
        root=Path(),
        manifest=ProjectManifest(
            version=1,
            project=name,
            agent=AgentConfig(
                name="support",
                entrypoint="app.main:run",
                model=ModelConfig(provider="anthropic", name="small-model"),
            ),
            gates=tuple(item.path for item in loaded.values()),
        ),
        suites={},
        campaigns={},
        attacks={},
        policy_sets={},
        gates=loaded,
        files={},
        hashes=ProjectHashes(
            agent="sha256:" + "a" * 64,
            suites={},
            policy_sets={},
            gates={gate.gate: config_hash(HashKind.GATE, gate) for gate in gates},
        ),
    )


def load_gate(project: LoadedProject, name: str) -> GateFile:
    return project.gates[name].model
