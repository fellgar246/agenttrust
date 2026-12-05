"""A stand-in for the ``docker`` command line, enough for the container backend tests.

``run`` executes the container's command as a local process with only the ``--env``
variables. Behavior comes from environment variables (the backend runs ``docker`` with
the caller's environment): ``FAKE_DOCKER_STATE`` (directory for the call log and pids),
``FAKE_DOCKER_DOWN``, ``FAKE_DOCKER_NO_IMAGE``, ``FAKE_DOCKER_RUNTIMES``,
``FAKE_DOCKER_OOM`` and ``FAKE_DOCKER_RUN_FAIL``.
"""

import json
import os
import signal
import sys
from pathlib import Path

VALUE_FLAGS = {
    "--name",
    "--label",
    "--user",
    "--cap-drop",
    "--security-opt",
    "--tmpfs",
    "--workdir",
    "--network",
    "--pids-limit",
    "--memory",
    "--memory-swap",
    "--cpus",
    "--mount",
    "--env",
    "--runtime",
    "--dns",
    "--add-host",
}
state = Path(os.environ["FAKE_DOCKER_STATE"])
args = sys.argv[1:]
with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\n")


def flag(name):
    return name in os.environ


if args[0] == "version":
    if flag("FAKE_DOCKER_DOWN"):
        sys.stderr.write("Cannot connect to the Docker daemon\n")
        sys.exit(1)
    print("28.0.1")
elif args[:2] == ["image", "inspect"]:
    if flag("FAKE_DOCKER_NO_IMAGE"):
        sys.stderr.write("Error: No such image\n")
        sys.exit(1)
    print("sha256:abc")
elif args[0] == "info":
    print(os.environ.get("FAKE_DOCKER_RUNTIMES", "io.containerd.runc.v2 runc "))
elif args[:2] == ["container", "prune"]:
    print("Total reclaimed space: 0B")
elif args[:2] == ["network", "prune"]:
    print("Deleted Networks:")
elif args[0] == "run":
    if flag("FAKE_DOCKER_RUN_FAIL"):
        sys.stderr.write("docker: Error response from daemon: pull access denied.\n")
        sys.exit(125)
    env, name, index = {}, None, 1
    while args[index].startswith("-"):
        option = args[index]
        if option in VALUE_FLAGS:
            value = args[index + 1]
            if option == "--env":
                key, _, item = value.partition("=")
                env[key] = item
            elif option == "--name":
                name = value
            index += 2
        else:
            index += 1
    command = args[index + 1 :]  # after the image
    (state / f"{name}.pid").write_text(str(os.getpid()), encoding="utf-8")
    os.execve(command[0], command, env)
elif args[0] == "kill":
    pid_file = state / f"{args[-1]}.pid"
    if not pid_file.exists():
        sys.exit(1)
    signum = signal.SIGTERM if args[2] == "TERM" else signal.SIGKILL
    try:
        os.kill(int(pid_file.read_text(encoding="utf-8")), signum)
    except ProcessLookupError:
        sys.exit(1)
elif args[0] == "inspect":
    print("true" if flag("FAKE_DOCKER_OOM") else "false")
elif args[0] == "rm":
    (state / f"{args[-1]}.pid").unlink(missing_ok=True)
else:
    sys.stderr.write(f"fake docker: unknown command {args}\n")
    sys.exit(2)
