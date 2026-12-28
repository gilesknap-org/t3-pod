"""Offline rootless Podman check. Run with python -m tests.tailnet_smoke.

Requires the pinned Tailscale image locally. The only changes to the run
command prevent pulling and networking. No sign-in or existing state is used.
"""

import multiprocessing
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from t3_pod import tailnet
from t3_pod.runtime import podman


def launch(state: Path, crash: bool) -> None:
    command = tailnet.run_args(state / "tailscale", state / "tailnet.cid")
    command[command.index("--network=private")] = "--network=none"
    command.insert(2, "--pull=never")
    with (
        patch.object(tailnet, "run_args", return_value=command),
        tailnet.container(state, []) as node,
    ):
        assert node.query("serve", "status", "--json") == {}
        for table in ("tcp", "tcp6"):
            rows = podman("exec", node.cid, "cat", f"/proc/net/{table}").splitlines()
            assert not any(row.split()[3] == "0A" for row in rows[1:])
        (state / "started").write_text(node.cid)
        if crash:
            os.kill(os.getpid(), signal.SIGKILL)


def main():
    assert podman("info", "--format", "{{.Host.Security.Rootless}}") == "true"
    for crash in (False, True):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            state = Path(folder)
            try:
                if crash:
                    child = multiprocessing.get_context("spawn").Process(
                        target=launch, args=(state, True)
                    )
                    child.start()
                    child.join(timeout=30)
                    if child.is_alive():
                        child.kill()
                        child.join()
                        raise TimeoutError("Tailscale smoke test timed out")
                    assert child.exitcode == -signal.SIGKILL
                else:
                    launch(state, crash=False)
                cid = (state / "started").read_text()
                for _ in range(100):
                    check = subprocess.run(["podman", "container", "exists", cid])
                    if check.returncode == 1:
                        break
                    check.check_returncode()
                    time.sleep(0.1)
                else:
                    raise AssertionError("Tailscale container left running")
                print("Removed after", "killed launcher" if crash else "normal exit")
            finally:
                tailnet.cleanup(state)


if __name__ == "__main__":
    main()
