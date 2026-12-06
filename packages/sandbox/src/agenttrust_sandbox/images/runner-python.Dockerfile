# The AgentTrust runner image: Python, the core, the sandbox (egress proxy) and the SDK.
# Built by `python -m agenttrust_sandbox.images build`. Dependabot updates this digest.
FROM python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b

COPY wheels/ /tmp/wheels/
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        /tmp/wheels/agenttrust_core-*.whl \
        /tmp/wheels/agenttrust_sandbox-*.whl \
        "$(ls /tmp/wheels/agenttrust-[0-9]*.whl)[langgraph]" \
    && rm -rf /tmp/wheels

USER 65532:65532
WORKDIR /work
