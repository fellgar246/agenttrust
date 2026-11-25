# agenttrust-sandbox

Sandbox backends for AgentTrust: they prepare a fresh environment for each trial, run the
agent runner there and tear it down.

- `standard`: a new hardened Docker container per trial (non-root, no capabilities,
  read-only root filesystem, no network, resource limits).
- `strict`: `standard` with the gVisor runtime (`runsc`); refused where it is missing.
- `none`: a local process without isolation, for development only (`--unsafe-local`).

The container profiles need the runner image, built from a clone of the repository:

```bash
uv run python -m agenttrust_sandbox.images build
```

License: Apache-2.0.
