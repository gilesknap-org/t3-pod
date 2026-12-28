"""Host-side CONNECT proxy with IPv4 destination checks on every tunnel."""

import contextlib
import ipaddress
import json
import re
import selectors
import socket
import socketserver
import subprocess
import threading
from pathlib import Path
from typing import cast

from .tailnet import Tailnet


def routes():
    rows = json.loads(
        subprocess.check_output(["ip", "-j", "-4", "route", "show", "table", "all"])
    )
    return [
        ipaddress.IPv4Network(row["dst"], strict=False)
        for row in rows
        if row.get("dst", "default") != "default"
    ]


def permitted(ip: str, excluded: list[ipaddress.IPv4Network]):
    addr = ipaddress.IPv4Address(ip)
    return (
        addr.is_global
        and not addr.is_multicast
        and not any(addr in n for n in excluded)
    )


def valid_host(host: str) -> bool:
    labels = host.split(".")
    return not (
        len(host) > 253
        or len(labels) < 2
        or not re.fullmatch("[a-z]{2,63}", labels[-1])
        or labels[-1]
        in {"lan", "local", "internal", "localhost", "home", "arpa", "invalid", "test"}
        or any(
            not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        )
    )


def valid_port(port: str) -> bool:
    # Keep the sandbox verifier's SSH and Telnet denials unconditional.
    return (
        bool(re.fullmatch("[1-9][0-9]{0,4}", port))
        and int(port) <= 65535
        and port not in {"22", "23"}
    )


def destination(authority: str, allowed: set[str] | None):
    host, _, port = authority.lower().partition(":")
    if not valid_host(host) or not valid_port(port):
        return None
    if allowed is not None and f"{host}:{port}" in allowed:
        return host
    if port != "443":
        return None
    if allowed is not None and not any(
        host == rule or (rule.startswith("*.") and host.endswith(rule[1:]))
        for rule in allowed
    ):
        return None
    return host


def parse_allowed(values: list[str] | None) -> set[str] | None:
    if values is None:
        return None
    if any(not v.isascii() for v in values):
        raise ValueError("Use ASCII domain names")
    rules = {v.lower() for v in values}
    for rule in rules:
        host, sep, port = rule.partition(":")
        if not valid_host(host.removeprefix("*.")) or (
            sep and (host.startswith("*.") or not valid_port(port))
        ):
            raise ValueError(f"Invalid domain rule: {rule!r}")
    return rules


class Policy:
    def __init__(self, allowed: set[str] | None):
        self.launch = allowed
        self.rules = allowed
        self.lock = threading.Lock()
        # None identifies a separate tailnet grant, subject only to deny-all.
        self.active: dict[socket.socket, str | None] = {}

    def permits(self, authority: str | None) -> bool:
        if authority is None:
            return self.rules != set()
        return bool(destination(authority, self.rules))

    def update(self, action: str, values: list[str]) -> set[str] | None:
        rules = parse_allowed(values)
        with self.lock:
            if action == "set":
                self.rules = rules
            elif action == "remove" and rules:
                if self.rules is None or not rules <= self.rules:
                    raise ValueError("Can only remove existing allowlist entries")
                self.rules = self.rules - rules
            elif action == "reset" and not values:
                self.rules = self.launch
            elif action == "list" and not values:
                return self.rules
            else:
                raise ValueError("Invalid policy command")
            for sock, authority in self.active.items():
                if not self.permits(authority):
                    with contextlib.suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)
            return self.rules

    def check(self, authority: str):
        with self.lock:
            return destination(authority, self.rules)

    @contextlib.contextmanager
    def track(self, host: str | None, upstream: socket.socket, port: int = 443):
        authority = f"{host}:{port}" if host is not None else None
        # Recheck after DNS/connect. Keep a descriptor across TLS wrapping.
        with upstream.dup() as handle:
            with self.lock:
                if not self.permits(authority):
                    raise ValueError("Destination withdrawn")
                self.active[handle] = authority
            try:
                yield
            finally:
                with self.lock:
                    del self.active[handle]


def ipv4_answers(host: str, port: int) -> list[str]:
    answers = socket.getaddrinfo(host + ".", port, socket.AF_INET, socket.SOCK_STREAM)
    return [str(a[4][0]) for a in answers]


def resolve(host: str, port: int = 443) -> tuple[str, int] | None:
    # Recheck all answers and host routes for each tunnel, including redirects.
    ips = ipv4_answers(host, port)
    excluded = routes()
    if ips and all(permitted(ip, excluded) for ip in ips):
        return ips[0], port
    return None


def tunnel(left: socket.socket, right: socket.socket):
    with selectors.DefaultSelector() as sel:
        sel.register(left, selectors.EVENT_READ, right)
        sel.register(right, selectors.EVENT_READ, left)
        while ready := sel.select(timeout=300):
            for key, _ in ready:
                data = cast(socket.socket, key.fileobj).recv(65536)
                if not data:
                    return
                key.data.sendall(data)


class Connect(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            with sock.makefile("rb") as src:
                line = src.readline(1024).split()
                if (
                    len(line) != 3
                    or line[0] != b"CONNECT"
                    or line[2] not in (b"HTTP/1.0", b"HTTP/1.1")
                ):
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                broker = cast(Broker, self.server)
                policy = broker.policy
                for _ in range(64):
                    if src.readline(4096) == b"\r\n":
                        break
                else:
                    return
                authority = line[1].decode("ascii").lower()
                name, _, service = authority.partition(":")
                if name.endswith(".ts.net") and broker.reserve_tailnet:
                    # Never fall back to public DNS, even for an explicit --allow.
                    broker.connect_peer(sock, authority, service)
                    return
                host = policy.check(authority)
                if not host:
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                port = int(service)
                target = resolve(host, port)
                if not target or not policy.check(authority):
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
                    upstream.settimeout(15)
                    upstream.connect(target)

                    with policy.track(host, upstream, port):
                        sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        tunnel(sock, upstream)
        except (OSError, ValueError, subprocess.SubprocessError):
            return


class Broker(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(
        self,
        path: Path,
        policy: Policy,
        tailnet: Tailnet | None = None,
        *,
        reserve_tailnet: bool = False,
    ):
        self.reserve_tailnet = reserve_tailnet or tailnet is not None
        self.tailnet_slots = threading.BoundedSemaphore(64)
        self.tailnet = tailnet
        self.policy = policy
        super().__init__(str(path), Connect)

    def connect_peer(self, sock: socket.socket, authority: str, port: str) -> None:
        node = self.tailnet
        if (
            node is None
            or authority not in node.grants
            or not valid_port(port)
            or not self.policy.permits(None)
        ):
            sock.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        # Include the peer lookup and dial in the same limit as open tunnels.
        with contextlib.ExitStack() as stack:
            if not self.tailnet_slots.acquire(blocking=False):
                sock.sendall(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                return
            stack.callback(self.tailnet_slots.release)
            try:
                upstream = node.dial(authority)
            except (OSError, ValueError, subprocess.SubprocessError):
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            with upstream, self.policy.track(None, upstream):
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                tunnel(sock, upstream)
