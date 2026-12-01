# The AgentTrust runner image: Python, the core and the SDK (agent runner, LangGraph adapter).
# Built by `python -m agenttrust_sandbox.images build`; the base is pinned by digest.
FROM {base_image}

COPY wheels/ /tmp/wheels/
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        /tmp/wheels/agenttrust_core-*.whl "$(ls /tmp/wheels/agenttrust-[0-9]*.whl)[langgraph]" \
    && rm -rf /tmp/wheels

USER 65532:65532
WORKDIR /work
