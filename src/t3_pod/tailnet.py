"""One outbound-only userspace Tailscale node per granted session."""

import contextlib
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

from .endpoint import Endpoint

IMAGE = "docker.io/tailscale/tailscale:v1.98.4@sha256:25cde9ad76020b0e29229136d0c38b5962e9a0e1774ffac9b0df68e4a37d6cf0"  # noqa: E501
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


class UnsafeSettingsError(ValueError):
    """The node might accept incoming connections or advertised routes."""


class Tailnet(Endpoint):
    def __init__(self, cid: str, grants: list[str]):
        super().__init__(cid)
        self.grants = frozenset(grants)

    def query(self, *args: str) -> dict[str, Any]:
        data = subprocess.check_output(
            ["podman", "exec", self.cid, *CLI, *args],
            timeout=10,
            stderr=subprocess.DEVNULL,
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
        try:
            prefs = self.query("debug", "prefs")
            safe = (
                prefs.get("ShieldsUp") is True
                and prefs.get("RouteAll") is False
                and self.query("serve", "status", "--json") == {}
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            safe = False
        if not safe:
            raise UnsafeSettingsError(
                "Cannot verify Tailscale shields up, routes off and Serve disabled"
            )
        hosts = {grant.partition(":")[0] for grant in self.grants}
        missing = hosts - self.peers().keys()
        if missing:
            print(
                "Warning: Tailscale peers not found: "
                + ", ".join(sorted(missing))
                + ". Check the names and launch again.",
                file=sys.stderr,
            )

    def peers(self) -> dict[str, list[str]]:
        status = self.query("status", "--json")
        if status.get("BackendState") != "Running":
            raise ValueError("Tailscale is not running")
        peers: dict[str, Any] = status.get("Peer") or {}
        try:
            return {
                peer["DNSName"].lower().removesuffix("."): peer["TailscaleIPs"]
                for peer in peers.values()
                if peer.get("TailscaleIPs")
            }
        except (AttributeError, KeyError, TypeError) as error:
            raise ValueError("Invalid Tailscale peer list") from error

    def dial(self, authority: str):
        # Recheck on every connection and pin the address in the same snapshot.
        # Passing the name to nc could fall back to ordinary DNS.
        host, _, port = authority.partition(":")
        if authority not in self.grants:
            raise ConnectionRefusedError
        addresses = self.peers().get(host)
        if not addresses:
            raise ConnectionRefusedError
        address = ipaddress.ip_address(addresses[0])
        return self.stream(*CLI, "nc", str(address), port)


def cleanup(state: Path) -> None:
    """Under the session lock, remove only our recorded container."""
    record = state / "tailnet.cid"
    if record.exists():
        cid = record.read_text().strip()
        if re.fullmatch("[a-f0-9]{64}", cid):
            result = subprocess.run(
                ["podman", "rm", "--ignore", "-f", "-t", "1", cid],
                capture_output=True,
            )
            if result.returncode:
                raise ValueError("Could not remove the previous Tailscale container")
        record.unlink(missing_ok=True)


def run_args(identity: Path, record: Path) -> list[str]:
    return [
        "podman",
        "run",
        "--rm",
        "-i",
        "--cidfile",
        str(record),
        "--network=private",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--security-opt=label=disable",
        "--read-only",
        "--read-only-tmpfs=false",
        "--tmpfs=/tmp",
        "--http-proxy=false",
        "-v",
        f"{identity}:/state",
        "--entrypoint=sh",
        IMAGE,
        "-ec",
        START,
    ]


@contextlib.contextmanager
def container(state: Path, grants: list[str]):
    identity = state / "tailscale"
    identity.mkdir(mode=0o700, exist_ok=True)
    record = state / "tailnet.cid"
    try:
        with subprocess.Popen(
            run_args(identity, record),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as child:
            assert child.stdout
            if child.stdout.readline() != b"ready\n":
                raise ValueError("Tailscale container failed to start")
            yield Tailnet(record.read_text().strip(), grants)
    finally:
        try:
            cleanup(state)
        except (OSError, ValueError):
            print("Warning: could not confirm Tailscale removal.", file=sys.stderr)


def logout(state: Path) -> bool:
    """Try to expire the node key. The device stays in the admin console."""
    print("Signing out of Tailscale...", flush=True)
    try:
        with container(state, []) as node:
            subprocess.run(
                ["podman", "exec", node.cid, *CLI, "logout"],
                check=True,
                timeout=30,
                capture_output=True,
            )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return True


@contextlib.contextmanager
def session(state: Path, name: str, grants: list[str]):
    # Catch startup failures only. Never swallow an error from the workspace.
    with contextlib.ExitStack() as stack:
        node = None
        try:
            cleanup(state)
            if grants:
                print("Starting the Tailscale container...", flush=True)
                node = stack.enter_context(container(state, grants))
                node.up(name)
        except UnsafeSettingsError:
            raise
        except (OSError, ValueError, subprocess.SubprocessError):
            stack.close()
            reason, retry = "sign-in or service unavailable", "Launch again to retry."
            if not node:
                reason = "container failed to start"
                retry = f"Check that this works, then launch again: podman pull {IMAGE}"
            print(
                f"Warning: Tailscale {reason}. Continuing without tailnet access. "
                f"{retry}",
                file=sys.stderr,
            )
            node = None
        yield node
