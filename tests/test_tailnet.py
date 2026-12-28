import json
import socket
import subprocess
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from t3_pod import proxy, runtime, tailnet
from t3_pod.endpoint import Endpoint
from t3_pod.tailnet import CLI, Tailnet

from .test_control import connect

CID = "a" * 64
HOST = "nas.example-tailnet.ts.net"
DEFAULT = HOST + ":443"
CUSTOM = HOST + ":8444"
PREFS = {"ShieldsUp": True, "RouteAll": False}
IP = "100.64.0.42"
STATUS = {
    "BackendState": "Running",
    "Peer": {
        "key": {
            "DNSName": HOST.upper() + ".",
            "TailscaleIPs": [IP, "fd7a:115c:a1e0::42"],
        }
    },
}


@pytest.fixture
def node():
    with patch.object(Endpoint, "state", return_value=b"started"):
        return Tailnet(CID, [DEFAULT, CUSTOM])


@pytest.mark.parametrize("port", ["443", "8444"])
def test_checked_peer(node: Tailnet, port: str):
    with (
        patch.object(subprocess, "run") as run,
        patch.object(subprocess, "check_output") as query,
        patch.object(node, "stream") as stream,
    ):
        query.side_effect = map(
            json.dumps,
            [
                PREFS,
                {},
                STATUS,
                STATUS
                | {"Peer": {"new": {"DNSName": HOST, "TailscaleIPs": ["100.64.0.43"]}}},
                STATUS | {"Peer": {}},
            ],
        )
        node.up("demo")
        command = run.call_args.args[0]
        assert command[:6] == ["podman", "exec", CID, *CLI, "up"]
        assert {
            "--shields-up",
            "--accept-routes=false",
            "--hostname=t3-pod-demo",
            "--qr",
            "--timeout=2m",
        } <= set(command)
        assert [c.args[0][5:] for c in query.call_args_list] == [
            ["debug", "prefs"],
            ["serve", "status", "--json"],
            ["status", "--json"],
        ]
        with pytest.raises(ConnectionRefusedError):
            node.dial("other.example-tailnet.ts.net:443")
        with pytest.raises(ConnectionRefusedError):
            node.dial(HOST + ":8443")
        node.dial(f"{HOST}:{port}")
        with pytest.raises(ConnectionRefusedError):
            node.dial(f"{HOST}:{port}")
        stream.assert_called_once_with(*CLI, "nc", "100.64.0.43", port)
        assert query.call_args.kwargs["stderr"] == subprocess.DEVNULL


@pytest.mark.parametrize(
    "answers",
    [
        [{}],
        [{"ShieldsUp": False, "RouteAll": False}],
        [PREFS | {"RouteAll": True}],
        [PREFS, {"TCP": {"443": {}}}],
        [PREFS, {"AllowFunnel": {}}],
        [PREFS, None],
        [PREFS, "malformed"],
        [PREFS, {"AllowFunnel": {"example": True}}],
    ],
)
def test_refuse_unverified_node(tmp_path: Path, node: Tailnet, answers: list[object]):
    with (
        patch.object(tailnet, "container", return_value=nullcontext(node)),
        patch.object(subprocess, "run"),
        patch.object(subprocess, "check_output", side_effect=map(json.dumps, answers)),
        pytest.raises(tailnet.UnsafeSettingsError, match="Cannot verify"),
        tailnet.session(tmp_path, "demo", [DEFAULT]),
    ):
        pytest.fail("unsafe settings allowed")


def test_failed_security_query(tmp_path: Path, node: Tailnet):
    with (
        patch.object(tailnet, "container", return_value=nullcontext(node)),
        patch.object(subprocess, "run"),
        patch.object(
            node, "query", side_effect=subprocess.TimeoutExpired("podman", 10)
        ),
        pytest.raises(tailnet.UnsafeSettingsError, match="Cannot verify"),
        tailnet.session(tmp_path, "demo", [DEFAULT]),
    ):
        pytest.fail("unverified settings allowed")


def test_missing_peer(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    missing = "absent.example-tailnet.ts.net"
    grants = [DEFAULT, missing + ":443"]
    with patch.object(Endpoint, "state", return_value=b"started"):
        node = Tailnet(CID, grants)
    with (
        patch.object(tailnet, "container", return_value=nullcontext(node)),
        patch.object(subprocess, "run"),
        patch.object(node, "query", side_effect=[PREFS, {}, STATUS, STATUS, STATUS]),
        patch.object(node, "stream") as stream,
        tailnet.session(tmp_path, "demo", grants) as active,
    ):
        assert active is node
        warning = capsys.readouterr().err
        assert missing in warning and HOST not in warning
        with pytest.raises(ConnectionRefusedError):
            node.dial(grants[1])
        node.dial(DEFAULT)
        stream.assert_called_once_with(*CLI, "nc", IP, "443")


@pytest.mark.parametrize("stage", ["start", "sign-in", "timeout", "expired", "service"])
def test_unavailable(tmp_path: Path, stage: str, capsys: pytest.CaptureFixture[str]):
    record = tmp_path / "tailnet.cid"
    command = ["podman", "exec", CID, "tailscale", "up"]
    failed = subprocess.CalledProcessError(1, command)

    def launch(*args: object, **kwargs: object):
        record.write_text(CID)
        child = MagicMock()
        child.__enter__.return_value.stdout.readline.return_value = (
            b"" if stage == "start" else b"ready\n"
        )
        return child

    def run(args: list[str], **kwargs: object):
        if args[1] == "exec":
            if stage == "sign-in":
                raise failed
            if stage == "timeout":
                raise subprocess.TimeoutExpired(command, 130)
        return subprocess.CompletedProcess[bytes](args, 0)

    with (
        patch.object(subprocess, "Popen", side_effect=launch),
        patch.object(subprocess, "run", side_effect=run) as calls,
        patch.object(Endpoint, "state", return_value=b"started"),
        patch.object(
            Tailnet,
            "query",
            side_effect=[
                PREFS,
                {},
                failed if stage == "service" else {"BackendState": "NeedsLogin"},
            ],
        ),
        tailnet.session(tmp_path, "demo", [DEFAULT]) as active,
    ):
        assert active is None and not record.exists()
        assert calls.call_args.args[0][-1] == CID
        assert calls.call_args.args[0][1] == "rm"
        warning = capsys.readouterr().err
        assert "without tailnet access" in warning and "aunch again" in warning
        assert (f"podman pull {tailnet.IMAGE}" in warning) is (stage == "start")
        assert CID not in warning


def test_no_dns_fallback_when_unavailable(tmp_path: Path):
    path = tmp_path / "proxy"
    with (
        proxy.Broker(path, proxy.Policy(None), reserve_tailnet=True) as broker,
        runtime.serving(broker),
        patch.object(proxy, "resolve") as dns,
    ):
        connect(path, HOST, 403).close()
        connect(path, HOST, 403, 8444).close()
        dns.assert_not_called()


def test_lifetime(tmp_path: Path):
    record = tmp_path / "tailnet.cid"
    with (
        patch.object(subprocess, "Popen") as start,
        patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        ) as remove,
        patch.object(Endpoint, "state", return_value=b"started"),
        patch.object(Tailnet, "up", side_effect=KeyboardInterrupt),
    ):
        with tailnet.session(tmp_path, "demo", []) as none:
            assert none is None
        start.assert_not_called()
        record.write_text("b" * 64)

        def launch(*args: object, **kwargs: object):
            assert not record.exists()
            record.write_text(CID)
            child = MagicMock()
            child.__enter__.return_value.stdout.readline.return_value = b"ready\n"
            return child

        start.side_effect = launch
        with (
            pytest.raises(KeyboardInterrupt),
            tailnet.session(tmp_path, "demo", [DEFAULT]),
        ):
            pytest.fail("unverified node accepted")
        assert [c.args[0][-1] for c in remove.call_args_list] == ["b" * 64, CID]
        assert not record.exists()
        identity = tmp_path / "tailscale"
        assert identity.stat().st_mode & 0o777 == 0o700
        assert start.call_args.kwargs["stderr"] == subprocess.DEVNULL
        command = start.call_args.args[0]
        assert {
            "--rm",
            "-i",
            "--network=private",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--security-opt=label=disable",
            "--read-only",
            "--tmpfs=/tmp",
            f"{identity}:/state",
            tailnet.IMAGE,
        } <= set(command)
        assert "--tun=userspace-networking" in command[-1]
        assert "listen" not in command[-1]


@pytest.mark.parametrize(
    "error", [None, subprocess.CalledProcessError(1, "x"), OSError()]
)
def test_logout(tmp_path: Path, node: Tailnet, error: Exception | None):
    with (
        patch.object(tailnet, "container", return_value=nullcontext(node)) as start,
        patch.object(subprocess, "run", side_effect=error) as run,
    ):
        assert tailnet.logout(tmp_path) == (error is None)
        start.assert_called_once_with(tmp_path, [])
        assert run.call_args.args[0] == ["podman", "exec", CID, *CLI, "logout"]
        assert run.call_args.kwargs["check"]
        assert run.call_args.kwargs["timeout"]


@pytest.mark.parametrize("port", [443, 8444])
def test_broker(tmp_path: Path, node: Tailnet, port: int):
    policy = proxy.Policy(None)
    path = tmp_path / "proxy"
    upstream, peer = socket.socketpair()
    with (
        peer,
        proxy.Broker(path, policy, node) as broker,
        runtime.serving(broker),
        patch.object(proxy, "resolve") as dns,
        patch.object(node, "dial", return_value=upstream) as dial,
    ):
        connect(path, "other.example-tailnet.ts.net", 403).close()
        policy.update("set", [HOST + ":8443", "*.ts.net"])
        connect(path, HOST, 403, 8443).close()
        connect(path, "other.example-tailnet.ts.net", 403).close()
        policy.update("set", ["other.example.org"])
        peer.settimeout(3)
        with connect(path, HOST.upper(), 200, port) as client:
            policy.update("set", ["another.example.org"])
            client.sendall(b"ok")
            assert peer.recv(2) == b"ok"
            policy.update("set", [])
            assert client.recv(1) == peer.recv(1) == b""
        connect(path, HOST, 403, port).close()
        dial.assert_called_once_with(f"{HOST}:{port}")
        policy.update("reset", [])
        dial.side_effect = subprocess.CalledProcessError(1, "podman")
        connect(path, HOST, 502).close()
        dns.assert_not_called()
        dns.return_value = None
        connect(path, "private.example.org", 403).close()
        dns.assert_called_once_with("private.example.org", 443)


def test_attached_window(
    tmp_path: Path, node: Tailnet, monkeypatch: pytest.MonkeyPatch
):
    import tempfile

    from t3_pod import cli, control, window

    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    project = tmp_path / "repo"
    project.mkdir()
    space = runtime.Workspace(project)
    grants = space.state / CID
    # A crashed session left its grant directory against the kept ID.
    space.record.write_text(CID)
    grants.mkdir()
    (grants / "stale.grant").touch()
    space.tailnet = [DEFAULT, CUSTOM]
    upstream, peer = socket.socketpair()

    def run(confined: window.Confined, command: list[str], **kwargs: object):
        assert set(confined.routes) == {3773, 7443, 7444, 7445}
        assert (
            f"--host-resolver-rules=MAP {HOST}:443 127.0.0.1:7444 , "
            f"MAP {HOST}:8444 127.0.0.1:7445 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
        ) in command
        assert "--remote-debugging-pipe" in command
        assert "?t3-pod-launch=" in command[-1]
        with confined.routes[7445]() as client:
            client.settimeout(3)
            peer.settimeout(3)
            client.sendall(b"tls")
            assert peer.recv(3) == b"tls"
            control.command(grants, "set", [])
            assert client.recv(1) == peer.recv(1) == b""
        with pytest.raises(ConnectionRefusedError):
            confined.routes[7444]()
        return 0

    with tempfile.TemporaryDirectory() as directory:
        monkeypatch.setenv("XDG_RUNTIME_DIR", directory)
        monkeypatch.setenv("DISPLAY", "localhost:1443")
        monkeypatch.setenv("PATH", "")
        with (
            peer,
            patch.object(tailnet, "session", return_value=nullcontext(node)) as start,
            patch.object(space, "container", return_value=nullcontext(CID)),
            patch.object(Endpoint, "state", return_value=b"started"),
            space.session(allowed={"public.example.org"}),
            patch.object(node, "dial", return_value=upstream) as dial,
            patch.object(space, "current", return_value=CID),
            patch.object(cli, "Endpoint"),
            patch.object(cli, "appearance_script", return_value=""),
            patch.object(cli, "browser_url", return_value="http://127.0.0.1:3773/"),
            patch.object(cli, "signal"),
            patch.object(window, "check"),
            patch.object(window, "restrict"),
            patch.object(window, "find_browser", return_value="chromium"),
            patch.object(window.Confined, "run", run),
        ):
            assert not (grants / "stale.grant").exists()
            start.assert_called_once_with(space.state, space.pod_name, space.tailnet)
            assert cli.open_window(space) == 0
            dial.assert_called_once_with(CUSTOM)
    assert (
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
        in window.browser_command("chromium", tmp_path, 3773)
    )


def test_connection_limit(tmp_path: Path, node: Tailnet):
    from t3_pod import window

    path = tmp_path / "proxy"
    with (
        proxy.Broker(path, proxy.Policy(None), node) as broker,
        runtime.serving(broker),
        ExitStack() as sockets,
    ):

        def dial(authority: str):
            if authority == CUSTOM:
                raise ConnectionRefusedError
            upstream, peer = socket.socketpair()
            sockets.enter_context(peer)
            return upstream

        with patch.object(node, "dial", side_effect=dial) as target:
            # Failed dials must release their slot too.
            connect(path, HOST, 502, 8444).close()
            clients = [
                sockets.enter_context(connect(path, HOST, 200)) for _ in range(64)
            ]
            with pytest.raises(ConnectionRefusedError):
                window.to_peer(path, DEFAULT)()
            connect(path, HOST, 503).close()
            assert target.call_count == 65
            clients[0].close()
            # Wait for the handler to finish before trying the window again.
            assert broker.tailnet_slots.acquire(timeout=3)
            broker.tailnet_slots.release()
            with window.to_peer(path, DEFAULT)():
                assert target.call_count == 66
