"""One outbound-only userspace Tailscale node per granted session."""

import contextlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

from .endpoint import Endpoint

IMAGE = (
    "docker.io/tailscale/tailscale:v1.98.4@sha256:"
    "25cde9ad76020b0e29229136d0c38b5962e9a0e1774ffac9b0df68e4a37d6cf0"
)
CLI = ("tailscale", "--socket=/tmp/tailscaled.sock")
# Keep stdin attached to the launcher. Even a crash closes its write end,
# ending the shell and the --rm container. Never start a TCP proxy here:
# userspace networking can forward incoming connections to localhost.
START = """
tailscaled --tun=userspace-networking --statedir=/state \
    --socket=/tmp/tailscaled.sock --no-logs-no-support >/dev/null 2>&1 &
for i in $(seq 100); do
    if test -S /tmp/tailscaled.sock; then
        echo ready
        read -r line || exit 0
    fi
    sleep 0.1
done
exit 1
"""


class Tailnet(Endpoint):
    def __init__(self, cid: str, grants: list[str]):
        super().__init__(cid)
        self.grants = frozenset(grants)

    def query(self, *args: str) -> dict[str, Any]:
        data = subprocess.check_output(
            ["podman", "exec", self.cid, *CLI, *args], timeout=10
        )
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("Invalid Tailscale response")
        return cast(dict[str, Any], result)

    def up(self, name: str) -> None:
        print(
            f"Waiting up to two minutes for Tailscale on t3-pod-{name}. "
            "If prompted, follow the link to sign in and approve the device.",
            flush=True,
        )
        subprocess.run(
            [
                "podman",
                "exec",
                self.cid,
                *CLI,
                "up",
                "--shields-up",
                "--accept-routes=false",
                "--accept-dns=false",
                f"--hostname=t3-pod-{name}",
                "--qr",
                "--timeout=2m",
            ],
            check=True,
            timeout=130,
        )
        prefs = self.query("debug", "prefs")
        if (
            prefs.get("ShieldsUp") is not True
            or prefs.get("RouteAll") is not False
            or self.query("serve", "status", "--json") != {}
        ):
            raise ValueError("Cannot verify outgoing-only Tailscale settings")
        hosts = {grant.partition(":")[0] for grant in self.grants}
        missing = hosts - self.peers()
        if missing:
            raise ValueError("Not a Tailscale peer: " + ", ".join(sorted(missing)))

    def peers(self) -> set[str]:
        status = self.query("status", "--json")
        if status.get("BackendState") != "Running":
            raise ValueError("Tailscale is not running")
        peers: dict[str, Any] = status.get("Peer") or {}
        try:
            return {
                peer["DNSName"].lower().removesuffix(".") for peer in peers.values()
            }
        except (AttributeError, KeyError, TypeError) as error:
            raise ValueError("Invalid Tailscale peer list") from error

    def dial(self, authority: str):
        # Check again on every connection. A name can leave the peer map.
        host, _, port = authority.partition(":")
        if authority not in self.grants or host not in self.peers():
            raise ConnectionRefusedError
        return self.stream(*CLI, "nc", host, port)


def cleanup(state: Path) -> None:
    """Under the session lock, remove only our recorded container."""
    record = state / "tailnet.cid"
    if record.exists():
        cid = record.read_text().strip()
        if re.fullmatch("[a-f0-9]{64}", cid):
            subprocess.run(
                ["podman", "rm", "--ignore", "-f", "-t", "1", cid],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        record.unlink(missing_ok=True)


@contextlib.contextmanager
def session(state: Path, name: str, grants: list[str]):
    cleanup(state)
    if not grants:
        yield None
        return
    identity = state / "tailscale"
    identity.mkdir(mode=0o700, exist_ok=True)
    record = state / "tailnet.cid"
    command = [
        "podman",
        "run",
        "--rm",
        "-i",
        "--cidfile",
        str(record),
        "--network=private",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--read-only-tmpfs=false",
        "--tmpfs=/tmp",
        "--http-proxy=false",
        "-v",
        f"{identity}:/state:Z",
        "--entrypoint=sh",
        IMAGE,
        "-ec",
        START,
    ]
    try:
        with subprocess.Popen(
            # Do not hold the launching terminal's stderr open after desktop
            # startup. Pass Podman's pull progress and errors on until ready.
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as child:
            assert child.stdout
            for line in child.stdout:
                if line == b"ready\n":
                    break
                print(line.decode(errors="replace"), end="", file=sys.stderr)
            else:
                raise ValueError("Tailscale container failed to start")
            node = Tailnet(record.read_text().strip(), grants)
            node.up(name)
            yield node
    finally:
        cleanup(state)
