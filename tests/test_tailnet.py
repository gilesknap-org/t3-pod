import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from t3_pod import tailnet
from t3_pod.endpoint import Endpoint
from t3_pod.tailnet import CLI, Tailnet

CID = "a" * 64
HOST = "nas.example-tailnet.ts.net"
DEFAULT = HOST + ":443"
CUSTOM = HOST + ":8444"
PREFS = {"ShieldsUp": True, "RouteAll": False}
STATUS = {"BackendState": "Running", "Peer": {"key": {"DNSName": HOST.upper() + "."}}}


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
            json.dumps, [PREFS, {}, STATUS, STATUS, STATUS | {"Peer": {}}]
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
        stream.assert_called_once_with(*CLI, "nc", HOST, port)


@pytest.mark.parametrize(
    "answers",
    [
        [{}],
        [{"ShieldsUp": False, "RouteAll": False}],
        [PREFS | {"RouteAll": True}],
        [PREFS, {"TCP": {"443": {}}}],
        [PREFS, {"AllowFunnel": {}}],
        [PREFS, None],
        [PREFS, {}, {"BackendState": "Stopped"}],
        [PREFS, {}, STATUS | {"Peer": None, "Self": {"DNSName": HOST}}],
        [PREFS, {}, STATUS | {"Peer": {"key": {"DNSName": "extra." + HOST}}}],
        [PREFS, {}, STATUS | {"Peer": {"key": {"NoName": True}}}],
    ],
)
def test_refuse_unverified_node(node: Tailnet, answers: list[object]):
    with (
        patch.object(subprocess, "run"),
        patch.object(subprocess, "check_output", side_effect=map(json.dumps, answers)),
        pytest.raises(ValueError),
    ):
        node.up("demo")


def test_lifetime(tmp_path: Path):
    record = tmp_path / "tailnet.cid"
    with (
        patch.object(subprocess, "Popen") as start,
        patch.object(subprocess, "run") as remove,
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
            child.__enter__.return_value.stdout = [b"pulling\n", b"ready\n"]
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
        assert start.call_args.kwargs["stderr"] == subprocess.STDOUT
        command = start.call_args.args[0]
        assert {
            "--rm",
            "-i",
            "--network=private",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--tmpfs=/tmp",
            f"{identity}:/state:Z",
            tailnet.IMAGE,
        } <= set(command)
        assert "--tun=userspace-networking" in command[-1]
        assert "listen" not in command[-1]


@pytest.mark.parametrize("port", [443, 8444])
def test_broker(tmp_path: Path, node: Tailnet, port: int):
    import socket

    from t3_pod import proxy, runtime

    from .test_control import connect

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
    import socket
    import tempfile
    from contextlib import nullcontext

    from t3_pod import cli, control, runtime, window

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
