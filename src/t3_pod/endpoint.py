"""Relay to an inspected container ID for one container lifetime."""

import re
import socket
import subprocess
import threading

from .engine import SOCAT


class Endpoint:
    def __init__(self, cid: str):
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise ValueError("expected inspected full container ID")
        self.cid = cid
        self.gone = False
        self.started = self.state()
        if not self.started:
            raise ConnectionRefusedError

    def state(self):
        """StartedAt while running; empty once stopped or removed; None when
        podman does not answer."""
        try:
            result = subprocess.run(
                [
                    "podman",
                    "container",
                    "inspect",
                    "-f",
                    "{{if .State.Running}}{{.State.StartedAt}}{{end}}",
                    self.cid,
                ],
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode == 0:
            return result.stdout.strip()
        if b"no such container" in result.stderr:
            self.gone = True
            return b""
        return None

    def changed(self):
        return self.state() != self.started

    def ended(self) -> str | None:
        """For the window, polled each second: why this lifetime is over, if it
        is. Only podman's own word counts: closing the window can stop the
        container, so a podman that is slow or fails, however long, does not."""
        state = self.state()
        if state is not None and state != self.started:
            return "the T3 container stopped or restarted"
        return None

    def connect(self, port: int = 3773):
        # The read-only image mount, not the agent's system.
        return self.stream(*SOCAT, "-", f"TCP:127.0.0.1:{port}")

    def stream(self, *command: str):
        """Connect to one command's stdin and stdout in this lifetime."""
        if self.changed():
            raise ConnectionRefusedError
        client, peer = socket.socketpair()
        try:
            with peer:
                proc = subprocess.Popen(
                    ["podman", "exec", "-i", self.cid, *command],
                    stdin=peer.fileno(),
                    stdout=peer.fileno(),
                    stderr=subprocess.DEVNULL,
                )
            threading.Thread(target=proc.wait, daemon=True).start()
            if self.changed():
                raise ConnectionRefusedError
            return client
        except BaseException:
            client.close()
            raise
