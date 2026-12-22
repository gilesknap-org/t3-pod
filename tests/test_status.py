"""t3-pod status, with live broker sockets and an inspected container."""

import json
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from t3_pod import cli, control, proxy, relay, runtime, settings, status
from t3_pod.runtime import (
    PROVIDER_FILES,
    Workspace,
    grant_directory,
    profile_mounts,
    provider_sources,
    serving,
)
from t3_pod.settings import LaunchOptions

CID = "c" * 64


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(runtime, "STATE", tmp_path / "home/state")
    path = tmp_path / "home/demo"
    path.mkdir(parents=True)
    return path


def run(project: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, list[str]]:
    """The printed values by label."""
    with patch.object(cli, "podman", return_value="true"):
        assert cli.main(["status", "--project", str(project)]) == 0
    rows: dict[str, list[str]] = {}
    label = ""
    for line in capsys.readouterr().out.splitlines():
        label = line[:14].strip() or label
        rows.setdefault(label, []).append(line[14:])
    return rows


def bind(source: Path | str, target: str, rw: bool) -> dict[str, Any]:
    return {"Type": "bind", "Source": str(source), "Destination": target, "RW": rw}


@contextmanager
def session(
    project: Path, rules: set[str] | None, *extra: dict[str, Any], strict: bool = False
) -> Generator[tuple[Path, relay.Control]]:
    """A running session's real control sockets and a fake container."""
    space = Workspace(project)
    space.record.write_text(CID)
    folder = space.state / CID
    policy = proxy.Policy(rules)
    gitlab = {"gitlab.example.org review 10.0.0.9"}
    info = {
        "Id": CID,
        "HostConfig": {"ReadonlyRootfs": strict},
        "Mounts": [
            bind(project, "/workspaces/demo", True),
            bind("/run/user/1/t3-pod/x", "/egress", False),
            bind("/run/user/1/t3-pod/x/policy.json", "/etc/t3code/policy.json", False),
            {
                "Type": "image",
                "Source": "i",
                "Destination": "/t3pod",
                "RW": False,
            },
            {
                "Type": "volume",
                "Name": space.name + "-threads",
                "Source": "/v",
                "Destination": "/root/.t3",
                "RW": True,
            },
            *extra,
        ],
    }

    def podman(*args: str) -> str:
        return CID if "-f" in args else json.dumps([info])

    with (
        patch.object(Workspace, "running", return_value=True),
        patch.object(runtime, "podman", podman),
        patch.object(status, "podman", podman),
        patch.object(relay, "Endpoint") as endpoint,
        grant_directory(folder),
        control.address(folder) as path,
        control.Control(path, policy, lambda _: gitlab) as https,
        serving(https),
    ):
        endpoint.return_value.state.return_value = b"t0"
        endpoint.return_value.started = b"t0"
        with relay.control(folder) as tcp, serving(tcp):
            yield folder, tcp


def test_running(project: Path, capsys: pytest.CaptureFixture[str]):
    # Saved options are not what is in force.
    saved = LaunchOptions(allow=["saved.example.org"], mount=["/saved"])
    settings.save(Workspace(project), saved, [])
    home = project.parent
    mounts = [
        bind(home / "data", "/mnt/data", False),
        bind(home / "out", "/mnt/out", True),
        bind(
            home / ".config/terminal-config/.env", "/user-terminal-config/.env", False
        ),
        # A project's own mount is never counted as t3-pod's.
        bind("/opt/skill", "/etc/claude-code/.claude/skills/verify-sandbox", False),
        {
            "Type": "volume",
            "Name": "cache",
            "Source": "/v",
            "Destination": "/cache",
            "RW": True,
        },
    ]
    with session(project, None, *mounts) as (folder, tcp):
        tcp.grants = {
            g.text: g
            for g in (
                relay.parse("10.1.0.0/16"),
                relay.parse("192.0.2.10:22,23"),
                relay.parse("127.0.0.1:11434"),
            )
        }
        for name in ("readonly", "edit"):
            (folder / f"{name}.grant").touch()
        with patch.object(tcp, "forward", return_value="Forwards: 8000:18000"):
            rows = run(project, capsys)
        assert rows == {
            # Named when first used after an upgrade, before its next launch.
            "Pod": ["demo (launched from ~/demo)"],
            "Project": ["~/demo"],
            "Session": ["Running. This is the access in force now."],
            "Image": ["Dedicated t3-pod image"],
            "Profile": ["Default (root with six capabilities, writable system)"],
            "HTTPS": ["Fully open: any public host on port 443"],
            "TCP": ["10.1.0.0/16 on all ports", "192.0.2.10:22,23"],
            "Port forwards": [
                "Pod 127.0.0.1:8000 -> host 127.0.0.1:18000 (all host users)",
                "Host 127.0.0.1:11434 -> pod 127.0.0.1:11434",
            ],
            "Read/write": [
                "volume cache -> /cache",
                "~/out -> /mnt/out",
                "~/demo -> /workspaces/demo",
            ],
            "Read-only": [
                "/opt/skill -> /etc/claude-code/.claude/skills/verify-sandbox",
                "~/data -> /mnt/data",
                "~/.config/terminal-config/.env -> /user-terminal-config/.env",
            ],
            "t3-pod's own": [
                "/egress, /etc/t3code/policy.json, /t3pod (read-only); "
                "/root/.t3 (read/write)"
            ],
            "GitHub": [
                "edit",
                "readonly (agents can copy the token if you chose to share it)",
            ],
            "GitLab": ["gitlab.example.org review 10.0.0.9"],
        }
        # A live change shows at once, in the words of t3-pod https.
        control.command(folder, "set", ["b.example.org", "a.example.org:8443"])
        assert run(project, capsys)["HTTPS"] == ["a.example.org:8443", "b.example.org"]
        control.command(folder, "set", [])
        rows = run(project, capsys)
        assert rows["HTTPS"] == ["All destinations denied"]
        assert rows["GitHub"] == ["edit", "readonly (HTTPS rules block api.github.com)"]


def test_running_strict_devcontainer(project: Path, capsys: pytest.CaptureFixture[str]):
    with session(project, set(), strict=True) as (folder, _):
        (folder / "devcontainer").touch()
        rows = run(project, capsys)
        assert rows["Image"] == ["Devcontainer ~/demo/.devcontainer/devcontainer.json"]
        assert rows["Profile"][0].startswith("Strict")
        for label in ("TCP", "Port forwards", "Read-only", "GitHub"):
            assert rows[label] == ["none"]
        # Nothing partial if a broker does not answer.
        (folder / "tcp").unlink()
        with patch.object(cli, "podman", return_value="true"):
            assert cli.main(["status", "--project", str(project)]) == 1
        out, err = capsys.readouterr()
        assert not out and "starting or stopping" in err


def test_not_running(
    project: Path, host_config: Path, capsys: pytest.CaptureFixture[str]
):
    with patch("builtins.input", side_effect=AssertionError):
        rows = run(project, capsys)
        assert not runtime.STATE.exists()  # Nor does it create anything else.
        assert not (project.parent / ".config").exists()
        assert rows["Session"] == ["Not running"]
        assert "no saved options" in rows["Next launch"][0]
        assert rows["HTTPS"] == [settings.OPEN]
        assert rows["TCP"] == rows["Port forwards"] == rows["Read-only"] == ["none"]
        profile = "~/.config/terminal-config"
        assert rows["Read/write"] == [
            "~/demo -> /workspaces/demo",
            f"{profile}/.codex -> /root/.codex",
            f"{profile}/.claude -> /root/.claude",
            f"{profile}/.claude.json -> /root/.claude.json",
            f"{profile} -> /root/.user-terminal-config",
        ]
        assert rows["GitHub"] == ["readonly, if saved in the keyring"]

        host_config.write_text('allow-ip = ["plc-01:22", "10.1.0.0/16"]\n')
        options = LaunchOptions(
            allow=["example.org"],
            allow_ip=["127.0.0.1:11434"],
            forward=["8000:18000"],
            mount=["/data/in"],
            mount_rw=["/data/out"],
            env_file="/data/secrets",
            isolated=True,
            gh_auth=["edit"],
        )
        space = Workspace(project)
        settings.save(space, options, [])
        with patch.object(relay.socket, "getaddrinfo", side_effect=AssertionError):
            rows = run(project, capsys)
    assert "saved options" in rows["Next launch"][0]
    assert rows["HTTPS"] == ["example.org"]
    assert rows["TCP"] == ["plc-01:22 (resolved at launch)", "10.1.0.0/16 on all ports"]
    assert len(rows["Port forwards"]) == 2
    assert rows["Read/write"][1:] == ["/data/out -> /mnt/out"]
    assert rows["Read-only"] == [
        "/data/in -> /mnt/in",
        "/data/secrets -> /root/.user-terminal-config/.env",
    ]
    assert rows["GitHub"] == ["edit (asked at launch)"]
    settings.save(space, LaunchOptions(allow=[]), [])
    assert run(project, capsys)["HTTPS"] == ["All destinations denied"]


CONFIG = "~/.config/terminal-config"
TARGET = "/root/.user-terminal-config"


@pytest.mark.parametrize("running", [False, True])
@pytest.mark.parametrize(
    ("options", "dotenv", "expected"),
    [
        ({}, False, []),
        ({}, True, [f"{CONFIG}/.env -> {TARGET}/.env"]),
        ({"no_env_file": True}, True, [f"{TARGET}/.env (hidden)"]),
        ({"env_file": "other"}, False, ["~/other -> /root/.env"]),
        (
            {"env_file": ".config/terminal-config/work.env"},
            True,
            [
                f"{CONFIG}/work.env -> {TARGET}/.env",
                f"{CONFIG}/work.env -> {TARGET}/work.env",
            ],
        ),
    ],
)
def test_terminal_config(
    project: Path,
    capsys: pytest.CaptureFixture[str],
    running: bool,
    options: dict[str, Any],
    dotenv: bool,
    expected: list[str],
):
    """The next launch and a session's real mounts show the same files."""
    home = project.parent
    folder = home / ".config/terminal-config"
    folder.mkdir(parents=True)
    names = ["bashrc", "zshrc", "work.env", *([".env"] if dotenv else [])]
    for path in (home / "other", *(folder / name for name in names)):
        path.touch()
    if "env_file" in options:
        options = {"env_file": str(home / options["env_file"])}
    launch = LaunchOptions(**options)
    settings.save(Workspace(project), launch, [])
    if running:
        binds = profile_mounts(folder, project, provider_sources(launch)[1])
        with session(project, None, *(bind(*mount) for mount in binds)):
            rows = run(project, capsys)
    else:
        rows = run(project, capsys)
    shell = [f"{CONFIG}/{name} -> {TARGET}/{name}" for name in ("bashrc", "zshrc")]
    assert sorted(rows["Read-only"]) == sorted([*shell, *expected])
    assert sorted(rows["Read/write"]) == sorted(
        [
            "~/demo -> /workspaces/demo",
            f"{CONFIG} -> {TARGET}",
            *(f"{CONFIG}/{name} -> /root/{name}" for name in PROVIDER_FILES),
        ]
    )


def test_not_running_devcontainer(project: Path, capsys: pytest.CaptureFixture[str]):
    (project / ".devcontainer").mkdir()
    (project / ".devcontainer/devcontainer.json").write_text("{}")
    rows = run(project, capsys)
    assert rows["Image"][0].endswith("or the dedicated image: asked at launch")
    assert "known only at launch" in rows["Read-only"][-1]
    either = f"{CONFIG} -> {TARGET} (dedicated image only)"
    assert either in rows["Read/write"]
    mounted = f"{CONFIG} (if the devcontainer mounts terminal-config; "
    assert any(row.startswith(mounted) for row in rows["Read/write"])
    space = Workspace(project)
    # The image still to be chosen decides where the environment file goes.
    folder = project.parent / ".config/terminal-config"
    folder.mkdir(parents=True)
    (folder / "bashrc").touch()
    settings.save(space, LaunchOptions(env_file="/data/secrets"), [])
    assert run(project, capsys)["Read-only"][:-1] == [
        f"{CONFIG}/bashrc -> {TARGET}/bashrc (dedicated image only)",
        "/data/secrets -> /root/.env (dedicated image only)",
        "/data/secrets -> /user-terminal-config/.env (devcontainer only)",
    ]
    (folder / ".env").touch()
    row = f"/data/secrets -> {TARGET}/.env (dedicated image only)"
    assert row in run(project, capsys)["Read-only"]
    chosen = LaunchOptions(devcontainer=True, strict=True, writable_parent=True)
    settings.save(space, chosen, [])
    rows = run(project, capsys)
    assert "asked" not in rows["Image"][0] and either not in rows["Read/write"]
    assert "Any parent workspace the devcontainer mounts" in rows["Read/write"]
    assert any("/home/ubuntu/.claude" in row for row in rows["Read/write"])
    assert f"{CONFIG}/.env -> /user-terminal-config/.env" in rows["Read-only"]
    # Only a launch that mounts the folder refuses a symlinked shell file.
    (folder / "bashrc").unlink()
    (folder / "bashrc").symlink_to("/data/bashrc")
    assert run(project, capsys)["Read/write"] == rows["Read/write"]
    (folder / "bashrc").unlink()
    settings.save(space, LaunchOptions(devcontainer=False), [])
    assert run(project, capsys)["Image"] == ["Dedicated t3-pod image"]


def test_tailnet_status(project: Path, capsys: pytest.CaptureFixture[str]):
    host = "nas.example-tailnet.ts.net"
    settings.save(Workspace(project), LaunchOptions(tailnet=[host]), [])
    assert run(project, capsys)["Tailnet"] == [host + ":443"]
    with session(project, None) as (folder, _):
        other = "work.example-tailnet.ts.net:8444"
        (folder / "tailnet").write_text(other)
        assert run(project, capsys)["Tailnet"] == [other]
        control.command(folder, "set", [])
        rows = run(project, capsys)
        assert rows["HTTPS"] == [settings.DENIED]
        assert rows["Tailnet"] == [other + " (blocked: all HTTPS denied)"]
