# The AgentTrust runner image: Python, the core, the sandbox (egress proxy) and the SDK.
# Built by `python -m agenttrust_sandbox.images build`. Dependabot updates this digest.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

COPY wheels/ /tmp/wheels/
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        /tmp/wheels/agenttrust_core-*.whl \
        /tmp/wheels/agenttrust_sandbox-*.whl \
        "$(ls /tmp/wheels/agenttrust-[0-9]*.whl)[langgraph]" \
    && rm -rf /tmp/wheels

USER 65532:65532
WORKDIR /work
