# Adapted from DiamondLightSource/t3-sandbox and claude-sandbox (Apache-2.0).
"""Run the desktop browser in a separate network namespace.

The only network listener there is loopback, relayed over a private Unix
socket to podman exec in the inspected workspace. The preflight uses a
short-lived local test listener instead. No application port gets published.
A TCP display and granted tailnet endpoints each get a fixed relay.
"""

import contextlib
import ctypes
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import cast

PORT = 3773
BROWSER_ENV = "T3_POD_BROWSER"
OSRELEASE = Path("/proc/sys/kernel/osrelease")
# Chromium-based only: the options below are Chromium's.
BROWSERS = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "microsoft-edge-stable",
)

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1

Connect = Callable[[], socket.socket]


class BrowserError(RuntimeError):
    """The window cannot be opened confined; the message says why."""


# --- the relay ---------------------------------------------------------------


def _pump(src: socket.socket, dst: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := src.recv(65536):
            dst.sendall(data)
    # Pass the end of the stream on; the other direction may still be open.
    with contextlib.suppress(OSError):
        dst.shutdown(socket.SHUT_WR)


def _join(client: socket.socket, connect: Connect) -> None:
    with client:
        try:
            server = connect()
        except OSError:
            return  # closing the client is its "connection refused"
        with server:
            back = threading.Thread(target=_pump, args=(server, client), daemon=True)
            back.start()
            _pump(client, server)
            back.join()


def relay(listener: socket.socket, connect: Connect) -> None:
    """Join each connection on ``listener`` to one from ``connect``."""
    with contextlib.suppress(OSError):  # closed
        while True:
            client, _ = listener.accept()
            threading.Thread(target=_join, args=(client, connect), daemon=True).start()


def to_port(port: int) -> Connect:
    return lambda: socket.create_connection(("127.0.0.1", port))


def x_display(env: Mapping[str, str]) -> dict[int, Connect]:
    """A relay for a TCP display on this host's loopback, such as ssh -X's
    ``localhost:10.0``: the namespace cannot reach that. DISPLAY is kept, so
    the same Xauthority cookie matches. Unix socket displays need none."""
    host, _, rest = env.get("DISPLAY", "").rpartition(":")
    number = rest.partition(".")[0]
    if host not in ("localhost", "127.0.0.1") or not number.isdecimal():
        return {}
    port = 6000 + int(number)
    return {port: lambda: socket.create_connection((host, port))}


def to_socket(path: str) -> Connect:
    def connect() -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        try:
            s.connect(path)
        except OSError:
            s.close()
            raise
        return s

    return connect


def to_peer(proxy: Path, authority: str) -> Connect:
    """Use the session broker so deny-all cuts off attached windows too."""

    def connect() -> socket.socket:
        client = to_socket(str(proxy))()
        try:
            client.settimeout(30)
            client.sendall(f"CONNECT {authority} HTTP/1.1\r\n\r\n".encode("ascii"))
            with client.makefile("rb") as response:
                if (
                    not response.readline().startswith(b"HTTP/1.1 200 ")
                    or response.readline() != b"\r\n"
                ):
                    raise ConnectionRefusedError
            client.settimeout(None)
            return client
        except BaseException:
            client.close()
            raise

    return connect


# --- inside the namespace ----------------------------------------------------

# On RHEL 8 the window took no typing until it was started with these. The likely
# cause is the desktop's input method: an abstract Unix socket, if it listens on
# one, belongs to the host's network namespace. So the browser handles keys
# itself. The cost is that an input method, for Chinese say, does not work in it.
OWN_KEYS = {"GTK_IM_MODULE": "gtk-im-context-simple", "XMODIFIERS": "@im=none"}


def enter_namespace(uid: int, gid: int) -> None:
    """Move this process, which must have one thread, to a network namespace
    with loopback only. It starts as root in podman's user namespace, which is
    what allows that, and leaves as ``uid`` and ``gid``, the user's own, in one
    that maps nobody else and has no rights over the network."""
    from fcntl import ioctl

    libc = ctypes.CDLL(None, use_errno=True)

    def unshare(flag: int) -> None:
        if libc.unshare(flag) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    unshare(CLONE_NEWNET)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        request = struct.pack("16sh22x", b"lo", 0)
        flags = struct.unpack("16sh22x", ioctl(s, SIOCGIFFLAGS, request))[1]
        ioctl(s, SIOCSIFFLAGS, struct.pack("16sh22x", b"lo", flags | IFF_UP))
    unshare(CLONE_NEWUSER)
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{uid} 0 1")
    Path("/proc/self/gid_map").write_text(f"{gid} 0 1")


def inner(
    folder: str,
    ports: Sequence[int],
    uid: int,
    gid: int,
    piped: bool,
    command: Sequence[str],
) -> int:
    """Enter the namespace, start the relays, and run ``command`` there."""
    if piped:
        # Chromium has its control pipe on descriptors 3 and 4. It comes as
        # stdin and stdout, which podman is sure to pass on.
        move((0, 1), 3)
        os.dup2(2, 1)
    try:
        enter_namespace(uid, gid)
    except OSError as e:
        print(f"t3-pod: no network namespace: {e.strerror}", file=sys.stderr)
        return NO_NAMESPACE
    for port in ports:
        listener = socket.create_server(("127.0.0.1", port))
        threading.Thread(
            target=relay, args=(listener, to_socket(f"{folder}/{port}")), daemon=True
        ).start()
    keep = (3, 4) if piped else ()
    env = {**os.environ, **OWN_KEYS}
    return subprocess.call(command, stdin=subprocess.DEVNULL, pass_fds=keep, env=env)


def move(fds: Sequence[int], to: int) -> None:
    """Give ``fds`` the numbers from ``to`` on, whatever held those."""
    from fcntl import F_DUPFD, fcntl

    for n, fd in enumerate([fcntl(fd, F_DUPFD, 16) for fd in fds], to):
        os.dup2(fd, n)  # inheritable, as a copy
        os.close(fd)


PODMAN = "podman"
NO_NAMESPACE = 96
PODMAN_FAILED = range(125, 128)  # podman's own statuses, not the command's
ESCAPED = 97

# Run inside the namespace by check(): argv is the relayed port, then HOST:PORT
# listeners that must be out of reach.
PROBE = f"""
import socket, sys
port, *outside = sys.argv[1:]
with socket.create_connection(("127.0.0.1", int(port)), 5) as s:
    assert s.recv(2) == b"ok"
for target in outside:
    host, _, p = target.rpartition(":")
    try:
        socket.create_connection((host, int(p)), 2).close()
    except OSError:
        pass
    else:
        sys.exit({ESCAPED})
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.sendto(b"out", (host, int(p)))
        except OSError:
            pass
"""


# --- outside -----------------------------------------------------------------


class Confined:
    """Runs commands in the namespace, relaying ``port``, and each of ``more``,
    to them."""

    def __init__(
        self,
        port: int,
        connect: Connect | None = None,
        more: Mapping[int, Connect] | None = None,
    ) -> None:
        # Private to the user: whoever opens a socket reaches its server.
        self._dir = tempfile.TemporaryDirectory(prefix="t3-browser-")
        self.folder = self._dir.name
        self.routes = {port: connect or to_port(port), **(more or {})}
        self._listeners: list[socket.socket] = []
        for n, target in self.routes.items():
            listener = socket.socket(socket.AF_UNIX)
            self._listeners.append(listener)
            listener.bind(f"{self.folder}/{n}")
            listener.listen(64)
            threading.Thread(target=relay, args=(listener, target), daemon=True).start()

    def __enter__(self) -> "Confined":
        return self

    def __exit__(self, *_: object) -> None:
        # Closing alone would leave a relay's thread waiting in accept().
        for listener in self._listeners:
            with contextlib.suppress(OSError):
                listener.shutdown(socket.SHUT_RDWR)
            listener.close()
        self._dir.cleanup()

    def run(
        self,
        command: Sequence[str],
        quiet: bool = False,
        until: Callable[[], bool] | None = None,
        control: Callable[[int, int], None] | None = None,
    ) -> int:
        """The command's status. Where ``until`` comes true first, or this
        process is stopped, the command is ended: 0. ``control`` is run beside
        it, with the descriptors to read from it and write to it."""
        # A fresh interpreter: unshare(CLONE_NEWUSER) needs a single thread.
        # -I, and this file by path, so nothing in the current directory (the
        # project, which the agent can write) is imported.
        argv = [PODMAN, "unshare", sys.executable, "-I", str(Path(__file__).resolve())]
        ports = ",".join(map(str, self.routes))
        argv += [INNER, self.folder, ports, str(os.getuid()), str(os.getgid())]
        output = subprocess.DEVNULL if quiet else None
        ours: list[int] = []
        theirs: list[int] = []
        if control:
            (a, write), (read, b) = os.pipe(), os.pipe()
            ours, theirs = [read, write], [a, b]
        child = subprocess.Popen(
            [*argv, "piped" if control else "", *command],
            stdin=theirs[0] if control else subprocess.DEVNULL,
            stdout=theirs[1] if control else output,
            stderr=output,
            start_new_session=True,  # so that one signal ends all of it
        )
        for fd in theirs:
            os.close(fd)
        if control:
            threading.Thread(target=control, args=ours, daemon=True).start()
        try:
            while True:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    return child.wait(1)
                if until is not None and until():
                    return 0
        finally:
            end_group(child)


def end_group(child: "subprocess.Popen[bytes]", patience: float = 10) -> None:
    """End ``child`` and all it started, and wait for them: a browser takes
    some seconds to quit, and holds its profile until then."""
    if child.poll() is not None:
        return
    for signum in (signal.SIGTERM, signal.SIGKILL):
        end = time.monotonic() + patience
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signum)
            while time.monotonic() < end:
                child.poll()  # reaped, or it would count as running
                os.killpg(child.pid, 0)
                time.sleep(0.05)
    child.wait()


def lan_address() -> str:
    """This machine's address on its network, or loopback when it has none.
    Connecting a UDP socket sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return str(s.getsockname()[0])
        except OSError:
            return "127.0.0.1"


def check() -> None:
    """Raise unless the namespace reaches the relayed port and nothing else:
    neither another loopback port nor this machine's own network address."""
    if shutil.which(PODMAN) is None:
        raise BrowserError("the window needs podman, which keeps it off the network.")
    with (
        socket.create_server(("127.0.0.1", 0)) as allowed,
        socket.create_server(("", 0)) as tcp,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
    ):
        port, other = allowed.getsockname()[1], tcp.getsockname()[1]
        udp.bind(("", other))
        udp.settimeout(0.5)

        def greet() -> None:
            with contextlib.suppress(OSError):
                conn, _ = allowed.accept()
                with conn:
                    conn.sendall(b"ok")

        threading.Thread(target=greet, daemon=True).start()
        outside = [f"{host}:{other}" for host in ("127.0.0.1", lan_address())]
        with Confined(port) as ns:
            code = ns.run([sys.executable, "-I", "-c", PROBE, str(port), *outside])
        try:
            udp.recvfrom(16)
            code = ESCAPED
        except OSError:  # nothing arrived
            pass
    if code == NO_NAMESPACE or code in PODMAN_FAILED:
        raise BrowserError(
            "podman could not give the window a network namespace.\n  It must be"
            " podman on this machine, run as an ordinary user. To see why, try:"
            "\n  podman unshare true"
        )
    if code == ESCAPED:
        raise BrowserError("the network namespace did not hold the test traffic.")
    if code:
        raise BrowserError("the relay into the network namespace does not work.")


def find_browser(
    env: Mapping[str, str], which: Callable[[str], str | None] = shutil.which
) -> str | None:
    """``T3_POD_BROWSER``, else the first Chromium-based browser."""
    if chosen := env.get(BROWSER_ENV):
        return which(chosen)
    return next((path for name in BROWSERS if (path := which(name))), None)


def restrict(profile: Path) -> None:
    """Set, in the profile and before each launch, Chromium's "block all
    downloads", and its URL block list to all but web pages, so that no link
    starts another program. What else the profile holds is kept,
    unless it is unreadable."""
    path = profile / "Default" / "Preferences"
    try:
        found = json.loads(path.read_bytes())
    except (OSError, ValueError):
        found = None
    preferences = cast(dict[str, object], found) if isinstance(found, dict) else {}
    preferences["download_restrictions"] = 3
    was = preferences.get("policy")
    policy = cast(dict[str, object], was) if isinstance(was, dict) else {}
    # What a page makes for itself (blob:, data:, about:) stays inside it. Other
    # sites are blocked by the namespace. links.py handles web links before
    # Chromium navigates.
    allowed = ["http://*", "https://*", "blob:*", "data:*", "about:*"]
    preferences["policy"] = {
        **policy,
        "url_blocklist": ["*"],
        "url_allowlist": allowed,
    }
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    new = path.with_name("Preferences.new")
    new.write_text(json.dumps(preferences))
    new.replace(path)


def window_open(profile: Path) -> bool:
    """Whether a browser is already running on ``profile``. A second one would
    hand over to it and quit at once, saying nothing. Chromium's lock is a
    link to ``HOST-PID``, which a crash leaves behind."""
    try:
        host, _, pid = os.readlink(profile / "SingletonLock").rpartition("-")
        command = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return False
    # After a crash or a restart the number may be another program's.
    return host == socket.gethostname() and os.fsencode(profile) in command


def browser_command(
    browser: str,
    profile: Path,
    port: int,
    wayland: bool = False,
    tailnet: Mapping[str, int] | None = None,
) -> list[str]:
    # Keep the original host for TLS and route only the connection.
    named = "".join(
        f"MAP {authority} 127.0.0.1:{number} , "
        for authority, number in (tailnet or {}).items()
    )
    return [
        browser,
        *(["--ozone-platform=wayland"] if wayland else []),
        f"--user-data-dir={profile}",
        # A proxy from the environment is out of reach in the namespace.
        "--no-proxy-server",
        f"--host-resolver-rules={named}MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        f"--app=http://127.0.0.1:{port}/",
    ]


INNER = "_inner"


def main(argv: Sequence[str]) -> int:
    if argv[:1] == [INNER]:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        folder, ports, uid, gid, piped, *command = argv[1:]
        numbers = [int(port) for port in ports.split(",")]
        return inner(folder, numbers, int(uid), int(gid), bool(piped), command)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
