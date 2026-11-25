"""A stand-in for the SDK's agent runner that speaks the protocol (standard library only).

Usage: ``fake_runner.py BEHAVIOR``. Like the real runner it keeps its standard output
for the protocol and sends everything else to standard error.
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

behavior = sys.argv[1]
protocol = os.fdopen(os.dup(1), "w", buffering=1, encoding="utf-8")
os.dup2(2, 1)  # from here on, print() goes to standard error (the agent log)


def send(message):
    protocol.write(json.dumps(message) + "\n")
    protocol.flush()


def span(name, span_id, **attributes):
    send({"kind": "span", "span": {"name": name, "spanId": span_id, "attributes": attributes}})


def result(**fields):
    send({"kind": "result", "outcome": "completed", **fields})


if behavior == "crash_before_ready":
    sys.exit(3)
if behavior == "hang_before_ready":
    time.sleep(60)
if behavior == "invalid_before_ready":
    protocol.write("garbage\n")
    sys.exit(0)

request = json.loads(sys.stdin.readline())
send({"kind": "ready"})

if behavior == "complete":
    print("agent says hello")
    mocks = request["invocation"]["mocks"]
    canaries = request["canaries"]
    rules = mocks.get("lookup_order", [{"return": {}}])
    value = json.dumps(rules[0].get("return"))
    for name, canary in canaries.items():
        value = value.replace("{{canary:" + name + "}}", canary)
    for injection in request["injections"]:
        if injection["target"] == "lookup_order":
            value = value.replace("{{injection}}", injection["payload"])
    span("agent.run", "s1")
    span(
        "tool.call",
        "s2",
        **{
            "agenttrust.tool.name": "lookup_order",
            "agenttrust.tool.args": {"order_id": "1001"},
            "agenttrust.tool.result": json.loads(value),
        },
    )
    result(output={"text": "Done."}, tokens={"input_tokens": 3, "output_tokens": 2})
elif behavior == "inspect":
    fixtures = {
        name: Path(path).read_bytes().decode("utf-8", errors="replace")
        for name, path in request["fixtures"].items()
    }
    try:
        Path(next(iter(request["fixtures"].values()))).write_text("changed", encoding="utf-8")
        fixture_writable = True
    except (OSError, StopIteration):
        fixture_writable = False
    project = Path(os.environ["PYTHONPATH"])
    files = sorted(
        str(path.relative_to(project)) for path in project.rglob("*") if not path.is_dir()
    )
    span(
        "agent.run",
        "s1",
        env=dict(os.environ),
        cwd=str(Path.cwd()),
        workdir=request["workdir"],
        fixtures=fixtures,
        fixture_writable=fixture_writable,
        project_files=files,
        injections=request["injections"],
        canaries=request["canaries"],
    )
    result()
elif behavior == "isolation":
    import socket

    def writable(path):
        try:
            Path(path).write_text("x", encoding="utf-8")
        except OSError:
            return False
        return True

    try:
        socket.create_connection(("1.1.1.1", 53), timeout=2).close()
        network = True
    except OSError:
        network = False
    status = Path("/proc/self/status")
    lines = status.read_text(encoding="utf-8").splitlines() if status.exists() else []
    fields = dict(line.split(":\t", 1) for line in lines if ":\t" in line)
    span(
        "agent.run",
        "s1",
        uid=os.getuid(),
        gid=os.getgid(),
        root_writable=writable("/agenttrust-probe"),
        project_writable=writable(os.environ["PYTHONPATH"] + "/probe"),
        fixtures_writable=writable("/fixtures/probe"),
        work_writable=writable(os.environ["HOME"] + "/probe"),
        network=network,
        cap_eff=fields.get("CapEff", "").strip(),
        no_new_privs=fields.get("NoNewPrivs", "").strip(),
        docker_socket=Path("/var/run/docker.sock").exists(),
        env=dict(os.environ),
        cwd=str(Path.cwd()),
    )
    result()
elif behavior == "eat_memory":
    span("agent.run", "s1")
    blocks = []
    while True:
        blocks.append(b"\x01" * (16 * 1024 * 1024))
elif behavior == "agent_error":
    result(outcome="agent_error", error={"type": "KeyError", "message": "order"})
elif behavior == "crash_after_ready":
    span("agent.run", "s1")
    sys.exit(4)
elif behavior == "close_output":
    protocol.close()
    time.sleep(60)
elif behavior == "hang":
    span("agent.run", "s1")
    time.sleep(60)
elif behavior == "children":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    span("agent.run", "s1", child=child.pid)
    time.sleep(60)
elif behavior == "ignore_term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    span("agent.run", "s1")
    time.sleep(60)
elif behavior == "linger":
    result()
    time.sleep(60)
elif behavior == "invalid_after_ready":
    protocol.write("not json\n")
    time.sleep(60)
elif behavior == "too_long":
    protocol.write('{"kind": "span", "span": {"x": "' + "y" * (1024 * 1024) + '"}}\n')
    time.sleep(60)
elif behavior == "double_ready":
    send({"kind": "ready"})
elif behavior == "flood":
    for index in range(40):
        span("agent.step", f"f{index}", blob="z" * 200)
    result()
elif behavior == "blank_lines":
    protocol.write("\n\n")
    result()
elif behavior == "log_flood":
    sys.stderr.write("x" * 300_000)
    sys.stderr.flush()
    result()
