import hashlib
import io
import json
import os
import runpy
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest

from t3_pod import cli, devcontainer, engine, hardening, runtime
from t3_pod.runtime import Workspace

NAME = "t3-pod-0123"
HOME = devcontainer.HOME


def expected(root: bool = False) -> dict[str, Any]:
    return {
        "name": NAME,
        "home": "/root" if root else HOME,
        "user": "root" if root else "ubuntu",
        "strict": not root,
        "tmpfs": [] if root else [HOME, "/var/devcontainer"],
        "mounts": [
            ["/t3pod", "image", "imageid", False],
            ["/egress", "bind", "/bridge", False],
            ["/workspaces", "bind", "/work", True],
            ["/cache", "volume", "t3-pod-0123-cache-shared", True],
        ],
    }


def inspection(root: bool = False) -> dict[str, Any]:
    maps = {
        "UidMap": ["0:1:1000", "1000:0:1", "1001:1001:64536"],
        "GidMap": ["0:1:1000", "1000:0:1", "1001:1001:64536"],
    }
    # As Podman 4.9 reports --cap-drop=all --cap-add=<CAPS>: the six are
    # Podman defaults, so CapAdd stays empty.
    caps = sorted("CAP_" + c for c in hardening.CAPS) if root else None
    return {
        "Id": "c" * 64,
        "Name": NAME,
        "Config": {
            "User": "root" if root else "1000:1000",
            "Labels": {engine.LABEL: NAME, "devcontainer.metadata": "[]"},
        },
        "EffectiveCaps": caps,
        "BoundingCaps": caps,
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": not root,
            "PidMode": "private",
            "IpcMode": "private",
            "Privileged": False,
            "Devices": [],
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges", "label=disable,label=disable"],
            "UsernsMode": "" if root else "private",
            "IDMappings": None if root else maps,
            "Tmpfs": {} if root else {HOME: "rw", "/var/devcontainer": "rw"},
        },
        "Mounts": [
            {
                "Destination": "/t3pod",
                "Type": "image",
                "Source": "imageid",
                "RW": False,
            },
            {
                "Destination": "/egress",
                "Type": "bind",
                "Source": "/bridge",
                "RW": False,
            },
            {
                "Destination": "/workspaces",
                "Type": "bind",
                "Source": "/work",
                "RW": True,
            },
            {
                "Destination": "/cache",
                "Type": "volume",
                "Name": "t3-pod-0123-cache-shared",
                "RW": True,
            },
        ],
    }


def test_check_accepts_hardened_container():
    engine.check(inspection(), expected())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("NetworkMode", "host"),
        ("Privileged", True),
        ("SecurityOpt", ["label=disable"]),
        ("SecurityOpt", ["no-new-privileges", "seccomp=unconfined"]),
        ("CapAdd", ["CAP_NET_RAW"]),
        ("Devices", [{"PathOnHost": "/dev/net/tun"}]),
        ("ReadonlyRootfs", False),
        ("IpcMode", "host"),
        ("IDMappings", {"UidMap": ["0:1000:1"], "GidMap": ["0:1000:1"]}),
        ("IDMappings", None),
        ("Tmpfs", {HOME: "rw"}),
    ],
)
def test_check_rejects_weakened_host_config(key: str, value: object):
    info = inspection()
    info["HostConfig"][key] = value
    with pytest.raises(ValueError, match="Unsafe"):
        engine.check(info, expected())


def test_check_root_mode():
    engine.check(inspection(root=True), expected(root=True))
    with pytest.raises(ValueError, match="Unsafe"):
        engine.check(inspection(), expected(root=True))
    with pytest.raises(ValueError, match="Unsafe"):
        engine.check(inspection(root=True), expected())
    info = inspection(root=True)
    info["HostConfig"]["UsernsMode"] = "host"
    with pytest.raises(ValueError, match="Unsafe"):
        engine.check(info, expected(root=True))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("CapAdd", ["CAP_NET_RAW"]),
        ("CapAdd", ["CAP_SYS_ADMIN"]),
        ("EffectiveCaps", ["CAP_CHOWN"]),
        ("EffectiveCaps", [*inspection(True)["EffectiveCaps"], "CAP_KILL"]),
        ("BoundingCaps", [*inspection(True)["BoundingCaps"], "CAP_SYS_ADMIN"]),
        ("ReadonlyRootfs", True),
        ("Tmpfs", {"/root": "rw"}),
        ("NetworkMode", "host"),
        ("SecurityOpt", ["label=disable"]),
        ("IDMappings", {"UidMap": ["0:1:1000"], "GidMap": ["0:1:1000"]}),
    ],
)
def test_check_root_mode_is_exact(key: str, value: object):
    info = inspection(root=True)
    target = info if key.endswith("Caps") else info["HostConfig"]
    target[key] = value
    with pytest.raises(ValueError, match="Unsafe"):
        engine.check(info, expected(root=True))
    info = inspection(root=True)
    info["HostConfig"]["CapAdd"] = ["CAP_SETFCAP"]
    engine.check(info, expected(root=True))


def test_check_rejects_other_users_and_foreign_containers():
    for change in ("user", "name", "label"):
        info = inspection()
        if change == "user":
            info["Config"]["User"] = "0"
        elif change == "name":
            info["Name"] = "other"
        else:
            del info["Config"]["Labels"][engine.LABEL]
        with pytest.raises(ValueError, match="Unsafe"):
            engine.check(info, expected())


def test_check_rejects_unexpected_mounts():
    info = inspection()
    info["Mounts"].append(
        {"Destination": "/host", "Type": "bind", "Source": "/", "RW": True}
    )
    with pytest.raises(ValueError, match="/host"):
        engine.check(info, expected())
    info = inspection()
    info["Mounts"][1]["RW"] = True
    with pytest.raises(ValueError, match="mounts"):
        engine.check(info, expected())


def test_check_ignores_own_image_overlay_after_first_start():
    info = inspection(root=True)
    overlay = {"Destination": "/t3pod", "Type": "bind", "RW": True}
    storage = f"/s/overlay-containers/{info['Id']}/userdata/overlay/1/merge"
    info["Mounts"].append(overlay | {"Source": storage})
    engine.check(info, expected(root=True))
    info["Mounts"][-1] = overlay | {
        "Source": "/s/overlay-containers/x/userdata/overlay/1"
    }
    with pytest.raises(ValueError, match="mounts"):
        engine.check(info, expected(root=True))


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    (tmp_path / "expected.json").write_text(json.dumps(expected()))
    return tmp_path


def test_run_is_created_validated_then_started(folder: Path):
    cid = "c" * 64
    with patch.object(
        engine, "podman", side_effect=[cid, json.dumps([inspection()])]
    ) as run:
        args = engine.guarded(folder, [*engine.RUN, "--name", NAME, "image", "cmd"])
    assert run.call_args_list == [
        call("create", "--name", NAME, "image", "cmd"),
        call(*engine.QUIET, "container", "inspect", cid),
    ]
    assert args == ["start", "--attach", "--sig-proxy=false", cid]
    assert (folder / "checked").read_text() == cid


def test_invalid_container_is_never_started(folder: Path):
    info = inspection()
    info["HostConfig"]["NetworkMode"] = "host"
    with (
        patch.object(engine, "podman", side_effect=["c" * 64, json.dumps([info])]),
        pytest.raises(ValueError),
    ):
        engine.guarded(folder, [*engine.RUN, "image"])
    assert not (folder / "checked").exists()


def test_restart_path_is_validated(folder: Path):
    info = inspection()
    info["HostConfig"]["Privileged"] = True
    with (
        patch.object(engine, "podman", return_value=json.dumps([info])),
        pytest.raises(ValueError),
    ):
        engine.guarded(folder, ["start", "abc"])
    # A later check that would pass does not undo the failure.
    safe = json.dumps([inspection()])
    with (
        patch.object(engine, "podman", return_value=safe),
        pytest.raises(FileExistsError),
    ):
        engine.guarded(folder, ["start", "abc"])
    assert (folder / "unsafe").exists() and not (folder / "checked").exists()


def test_unanswered_inspection_is_not_a_failed_check(folder: Path):
    error = subprocess.CalledProcessError(125, "podman")
    with (
        patch.object(engine, "podman", side_effect=error),
        pytest.raises(subprocess.CalledProcessError),
    ):
        engine.guarded(folder, ["start", "abc"])
    assert not (folder / "unsafe").exists()


def test_first_exec_starts_relays_once(folder: Path):
    cid = "c" * 64
    with pytest.raises(ValueError, match="unvalidated"):
        engine.guarded(folder, ["exec", "-i", cid, "/bin/sh"])
    (folder / "checked").write_text(cid)
    with pytest.raises(ValueError, match="unvalidated"):
        engine.guarded(folder, ["exec", "-i", "d" * 64, "/bin/sh"])
    with (
        patch.object(engine, "podman", return_value="") as run,
        patch.object(engine, "bridge") as bridge,
    ):
        args = ["exec", "-i", "-u", "ubuntu", cid, "/bin/sh"]
        assert engine.guarded(folder, args) == args
        assert engine.guarded(folder, args) == args
    bridge.assert_called_once_with(cid, HOME)
    proxy, github, gitlab, markers = run.call_args_list
    assert proxy.args[:4] == ("exec", "-d", cid, *engine.LOADER[:1])
    assert proxy.args[-1] == "UNIX-CONNECT:/egress/proxy"
    assert gitlab.args[-1] == "UNIX-CONNECT:/egress/gitlab"
    assert github.args[-1] == "UNIX-CONNECT:/egress/github"
    assert markers == call("exec", cid, "touch", *engine.MARKERS)


def test_first_exec_sets_up_apt_as_root(folder: Path):
    cid = "c" * 64
    (folder / "expected.json").write_text(json.dumps(expected(root=True)))
    (folder / "checked").write_text(cid)
    with (
        patch.object(engine, "podman", return_value="") as run,
        patch.object(engine, "bridge") as bridge,
        patch.object(hardening, "apt") as apt,
    ):
        engine.guarded(folder, ["exec", "-i", "-u", "root", cid, "/bin/sh"])
    apt.assert_called_once_with(cid)
    bridge.assert_not_called()
    assert len(run.call_args_list) == len(engine.RELAYS)


@pytest.mark.parametrize(
    "args", [["rm", "-f", "x"], ["cp", "a", "b"], ["run", "image"], ["system", "reset"]]
)
def test_unexpected_calls_refused(folder: Path, args: list[str]):
    with pytest.raises(ValueError, match="Unexpected"):
        engine.guarded(folder, args)


def test_only_inspect_is_quietened(folder: Path):
    assert engine.guarded(folder, ["inspect", "x"]) == [
        "--log-level=error",
        "inspect",
        "x",
    ]
    assert engine.guarded(folder, ["ps", "-a"]) == ["ps", "-a"]


def test_wrapper_script_is_executable_outside_tmp(tmp_path: Path):
    path = engine.script(tmp_path)
    assert path.parent == tmp_path and path.stat().st_mode & 0o700 == 0o700
    text = path.read_text()
    assert text.startswith("#!/bin/sh\nexec ") and str(tmp_path) in text
    root = str(Path(engine.__file__).resolve().parent.parent)
    assert root in text and "/tmp/" not in text.replace(str(tmp_path), "")


def test_wrapper_refusal_is_recorded(folder: Path, capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit):
        engine.main([str(folder), "rm", "x"])
    assert "Unexpected" in (folder / "refusal").read_text()
    assert "t3-pod: Unexpected" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("value", "result"),
    [
        (
            "source=/a/b/..,target=/workspaces,type=bind",
            (Path("/a"), "/workspaces", True),
        ),
        (
            {"source": "/x", "target": "/y", "type": "bind", "readonly": True},
            (Path("/x"), "/y", False),
        ),
        ("type=bind,src=/x,dst=/y,ro", (Path("/x"), "/y", False)),
        (
            {"source": "cache", "target": "/cache", "type": "volume"},
            (Path("cache"), "/cache", True),
        ),
    ],
)
def test_parse_mount(value: object, result: runtime.Mount):
    assert devcontainer.parse_mount(value) == result


@pytest.mark.parametrize(
    "value",
    [
        "type=tmpfs,target=/x",
        "type=bind,source=relative,target=/x",
        "type=volume,source=/abs,target=/x",
        "type=bind,source=/x,target=/y,bind-propagation=shared",
        "type=bind,source=/x,target=relative",
        42,
    ],
)
def test_parse_mount_rejects(value: object):
    with pytest.raises(ValueError):
        devcontainer.parse_mount(value)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    monkeypatch.setattr(devcontainer, "STATE", tmp_path / "state")
    storage = [tmp_path / "storage"]
    monkeypatch.setattr(devcontainer, "container_storage", lambda: storage)
    folder = tmp_path / "work" / "ibek"
    (folder / ".devcontainer").mkdir(parents=True)
    (folder / ".devcontainer/devcontainer.json").write_text("{}")
    (folder / "Dockerfile").write_text("FROM base AS developer\n")
    return folder


def configuration(project: Path) -> dict[str, Any]:
    return {
        "configuration": {
            "build": {"dockerfile": "../Dockerfile", "target": "developer"},
            "initializeCommand": "mkdir -p /home/user/.config/terminal-config",
            "runArgs": ["--net=host", "--device=/dev/net/tun"],
            "mounts": [
                {
                    "source": str(project.parent / "config"),
                    "target": "/user-terminal-config",
                    "type": "bind",
                },
                {"source": "shared", "target": "/cache", "type": "volume"},
            ],
            "postCreateCommand": "uv sync",
            "configFilePath": {"path": "x"},
        },
        "workspace": {
            "workspaceFolder": "/workspaces/ibek",
            "workspaceMount": f"source={project}/..,target=/workspaces,type=bind",
        },
    }


def make_plan(
    project: Path,
    data: dict[str, Any] | None = None,
    writable_parent: bool = False,
    strict: bool = False,
):
    workspace = Workspace(project)
    workspace.git = {"GIT_AUTHOR_NAME": "Ada"}
    output = json.dumps(data or configuration(project))
    result = subprocess.CompletedProcess([], 0, output, "")
    with (
        patch.object(devcontainer, "cli", return_value=["node", "cli.js"]),
        patch.object(subprocess, "run", return_value=result) as run,
    ):
        workspace.strict = strict
        plan = devcontainer.plan(workspace, writable_parent)
    args = run.call_args.args[0]
    assert args[:3] == ["node", "cli.js", "read-configuration"]
    assert f"{engine.LABEL}={workspace.name}" in args
    return workspace, plan


def test_plan_renames_volumes_and_drops_run_args(project: Path):
    workspace, plan = make_plan(project)
    assert plan.workspace == (project.parent, "/workspaces", False)
    assert plan.dropped == ["--net=host"]
    renamed = f"{workspace.name}-cache-shared"
    assert plan.volumes == [("shared", renamed, "/cache")]
    assert (plan.folder / "podman").stat().st_mode & 0o100
    override = plan.override(["--network=none"])
    assert override["runArgs"] == ["--network=none"]
    assert override["remoteUser"] == override["containerUser"] == "root"
    assert override["updateRemoteUserUID"] is False
    assert "configFilePath" not in override
    assert override["mounts"] == [
        f"type=bind,source={project},target=/workspaces/ibek,bind-nonrecursive",
        f"type=bind,source={project.parent / 'config'},target=/user-terminal-config"
        ",bind-nonrecursive",
        f"type=volume,source={renamed},target=/cache",
    ]
    assert override["workspaceMount"] == (
        f"type=bind,source={project.parent},target=/workspaces,bind-nonrecursive"
        ",readonly"
    )


def test_writable_parent_flag(project: Path, capsys: pytest.CaptureFixture[str]):
    _, plan = make_plan(project, writable_parent=True)
    assert plan.workspace == (project.parent, "/workspaces", True)
    assert all(source != project for source, _, _ in plan.binds)
    assert plan.override([])["workspaceMount"] == (
        f"type=bind,source={project.parent},target=/workspaces,bind-nonrecursive"
    )
    plan.summary()
    with patch("builtins.input", return_value="y"):
        plan.approve(False)
    out = capsys.readouterr().out
    assert "every sibling folder is writable" in out and ".git/hooks" in out
    plan.approve(True)
    assert ".git/hooks" in capsys.readouterr().out


def test_summary_lists_parent_mount_and_dropped_args(
    project: Path, capsys: pytest.CaptureFixture[str]
):
    _, plan = make_plan(project)
    plan.summary()
    out = capsys.readouterr().out
    assert f"Read-only parent workspace {str(project.parent)!r}" in out
    assert ".git/hooks" not in out
    assert "Dropped runArgs: --net=host" in out
    assert "postCreateCommand" in out
    plan.workspace = (project.parent.parent / "other", "/workspaces", True)
    plan.summary()
    out = capsys.readouterr().out
    assert "Writable workspace mount" in out and "--writable-parent" not in out


def test_writable_parent_must_exclude_launcher(project: Path):
    data = configuration(project)
    data["workspace"]["workspaceMount"] = (
        f"source={project.parent},target=/workspaces,type=bind"
    )
    with patch.object(devcontainer, "protected", return_value=[project.parent / "t3"]):
        make_plan(project, data)
        with pytest.raises(ValueError, match="contains the t3-pod"):
            make_plan(project, data, writable_parent=True)


@pytest.mark.parametrize(
    "setting",
    [{"privileged": True}, {"capAdd": ["SYS_ADMIN"]}, {"dockerComposeFile": "x"}],
)
def test_unsupported_settings(project: Path, setting: dict[str, Any]):
    data = configuration(project)
    data["configuration"].update(setting)
    with pytest.raises(ValueError, match="unsupported"):
        make_plan(project, data)


def test_approval_is_remembered_until_inputs_change(
    project: Path, capsys: pytest.CaptureFixture[str]
):
    (project / ".devcontainer/devcontainer.json").write_text(
        '{"remoteEnv": {"DISPLAY": "${localEnv:DISPLAY}"}}'
    )
    data = configuration(project)
    _, plan = make_plan(project, data)
    with patch("builtins.input", return_value="n") as ask:
        with pytest.raises(ValueError, match="not approved"):
            plan.approve(False)
        out = capsys.readouterr().out
        assert "run on your host" in out and "initializeCommand" in out
        assert out.startswith(
            "\n\nt3-pod: Devcontainer host access\n\n  Project devcontainer:"
        )
        assert "    Host variables copied: DISPLAY\n\nApprove this devcontainer" in out
        assert str(project / "Dockerfile") in out
        ask.return_value = "y"
        plan.approve(False)
        plan.approve(False)
        assert ask.call_count == 2
        (project / "Dockerfile").write_text("FROM other\n")
        plan.approve(False)
        assert ask.call_count == 3
        assert "Changed devcontainer" in capsys.readouterr().out
        (project / ".devcontainer/devcontainer-lock.json").write_text("{}")
        with pytest.raises(ValueError):
            ask.return_value = ""
            plan.approve(False)


@pytest.mark.parametrize("kind", ["default", "explicit", "legacy"])
def test_approval_tracks_build_context(project: Path, kind: str):
    data = configuration(project)
    config = data["configuration"]
    context = project
    if kind != "default":
        context = project / "inputs"
        context.mkdir()
        if kind == "legacy":
            config["dockerFile"] = config.pop("build")["dockerfile"]
            config["context"] = "../inputs"
        else:
            config["build"]["context"] = "../inputs"
    _, plan = make_plan(project, data)
    script = context / "setup.sh"
    with patch("builtins.input", return_value="y") as ask:
        plan.approve(False)
        if kind != "default":
            (project / "unrelated").touch()
        plan.approve(True)
        for change in (
            lambda: script.write_text("first"),
            lambda: script.write_text("second"),
            lambda: script.chmod(0o755),
            script.unlink,
        ):
            change()
            with pytest.raises(ValueError, match="without --yes"):
                plan.approve(True)
            plan.approve(False)
        assert ask.call_count == 5


@pytest.mark.parametrize(
    "command",
    ["./init.sh", ["sh", "init.sh"], {"setup": "./init.sh"}, "mkdir -p /x; ./init.sh"],
)
def test_script_needs_fresh_approval(project: Path, command: object):
    _, plan = make_plan(project)
    plan.config["build"]["context"] = "."
    plan.config["initializeCommand"] = command
    script = project / "init.sh"
    script.write_text("first")
    with patch("builtins.input", return_value="y") as ask:
        plan.approve(False)
        script.write_text("second")
        with pytest.raises(ValueError, match="initializeCommand.*without --yes"):
            plan.approve(True)
        plan.approve(False)
        assert ask.call_count == 2


@pytest.mark.parametrize("kind", ["external", "link", "options", "missing"])
def test_untracked_inputs_require_review(project: Path, kind: str):
    _, plan = make_plan(project)
    if kind == "external":
        plan.config["build"]["context"] = "../.."
    elif kind == "missing":
        plan.config["build"]["context"] = "../generated"
    elif kind == "link":
        (project / "link").symlink_to(project.parent, target_is_directory=True)
    else:
        plan.config["build"]["options"] = ["--build-context=extra=.."]
    with patch("builtins.input", return_value="y"):
        plan.approve(False)
    with pytest.raises(ValueError, match="every launch.*without --yes"):
        plan.approve(True)


def test_yes_refuses_a_first_launch(project: Path):
    _, plan = make_plan(project)
    with pytest.raises(ValueError, match="approved interactively once"):
        plan.approve(True)
    with patch("builtins.input", return_value="y") as ask:
        plan.approve(False)
        plan.approve(True)
    ask.assert_called_once()


def test_cli_archive_is_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(devcontainer, "CACHE", tmp_path)
    response = MagicMock()
    response.__enter__.return_value.read.return_value = b"tampered"
    with (
        patch("urllib.request.urlopen", return_value=response),
        pytest.raises(ValueError, match="checksum"),
    ):
        devcontainer.archive()
    assert not list(tmp_path.iterdir())
    monkeypatch.setattr(devcontainer, "SHA256", hashlib.sha256(b"good").hexdigest())
    response.__enter__.return_value.read.return_value = b"good"
    with patch("urllib.request.urlopen", return_value=response) as fetch:
        assert devcontainer.archive() == b"good"
        assert devcontainer.archive() == b"good"
    fetch.assert_called_once()


def test_cli_extracts_bundle(tmp_path: Path):
    import tarfile

    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        info = tarfile.TarInfo("package/dist/spec-node/devContainersSpecCLI.js")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"js"))
    with patch.object(devcontainer, "archive", return_value=data.getvalue()):
        node, bundle = devcontainer.cli(tmp_path)
    assert Path(node).name == "node" and Path(bundle).read_text() == "js"


def test_offer_devcontainer(project: Path, capsys: pytest.CaptureFixture[str]):
    choose = cli.choose_devcontainer
    with patch("builtins.input", return_value=""):
        assert choose(project, None, False)
    prompt = capsys.readouterr().out
    assert prompt.startswith("\n\n") and prompt.endswith("[Y/n] ")
    with patch("builtins.input", return_value="n"):
        assert not choose(project, None, False)
    with patch("builtins.input") as ask:
        assert choose(project, True, False)
        assert choose(project, None, True)
        assert not choose(project, False, True)
        assert not choose(project.parent, None, False)
    ask.assert_not_called()
    with pytest.raises(ValueError, match="Missing"):
        choose(project.parent, True, False)


def test_devcontainer_flags_apply_at_launch_only():
    for args in (
        ["build", "--devcontainer"],
        ["build", "--writable-parent"],
        ["--dedicated", "--writable-parent"],
        ["build", "--strict"],
        ["reset", "--strict"],
    ):
        with pytest.raises(SystemExit):
            cli.main(args)
    with pytest.raises(SystemExit):
        cli.main(["--devcontainer", "--dedicated"])


def test_exec_replays_environment_with_tools_on_path(project: Path):
    _, plan = make_plan(project)
    command = plan.exec("bash")
    assert command[:3] == ["node", "cli.js", "exec"]
    assert command[command.index("--id-label") + 1] == plan.label
    assert command[-1] == "bash"
    assert devcontainer.PATH in command[-3]


def test_pairing_reads_devcontainer_log(tmp_path: Path):
    from t3_pod.pairing import browser_url

    log = tmp_path / "t3.log"
    log.write_bytes(b"pairingUrl: http://127.0.0.1:3773/pair#token=abc_1\n")
    endpoint = MagicMock(cid="c" * 64)
    endpoint.changed.return_value = False
    with patch.object(subprocess, "check_output") as logs:
        url = browser_url(endpoint, tmp_path, log)
    logs.assert_not_called()
    assert url == "http://127.0.0.1:3773/pair#token=abc_1"


def test_plan_refuses_while_session_runs(project: Path):
    import fcntl

    workspace = Workspace(project)
    with (workspace.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="Session running"):
            devcontainer.plan(workspace)


@pytest.mark.parametrize("strict", [False, True])
def test_terminal_config_mount(
    project: Path, monkeypatch: pytest.MonkeyPatch, strict: bool
):
    """The profile in use replaces the project's terminal-config mount."""
    root = project.parent.parent
    login, work = root / "config", root / "profiles/work"
    for folder in (login, work):
        folder.mkdir(parents=True)
        for name in ("bashrc", "inputrc", "forge_auth"):
            (folder / name).write_text("x")
    old = login / "t3-pod-history/key/.bash_eternal_history"
    old.parent.mkdir(parents=True)
    old.write_text("old")
    monkeypatch.setattr(devcontainer, "profile_path", MagicMock(return_value=login))
    data = configuration(project)
    data["configuration"]["mounts"][0]["source"] = str(login)
    workspace, plan = make_plan(project, data, strict=strict)
    target = "/user-terminal-config"
    assert plan.replaced == target
    assert all(path != target for _, path, _ in plan.binds)
    assert login.resolve() in devcontainer.protected()

    def launch(
        profile: Path | None, env_file: Path | None = None
    ) -> tuple[set[tuple[Any, ...]], list[str], str]:
        """The terminal-config and home mounts, the tmpfs mounts and the start
        command. The reuse record holds the same mounts."""
        bridge = root / "bridge"
        bridge.mkdir()
        with (
            patch.object(devcontainer, "workspace_image", return_value="imageid"),
            patch.object(workspace, "reuse") as reuse,
            patch.object(workspace, "finish"),
            patch.object(plan, "up", return_value="c" * 64),
            patch.object(subprocess, "Popen", return_value=MagicMock(pid=1)) as popen,
            patch.object(devcontainer.hardening, "ready", return_value=True),
            patch.object(devcontainer.os, "killpg"),
        ):
            with plan.container(workspace, bridge, profile, env_file, ()):
                pass
        policy = bridge / ("linked-policy.json" if workspace.tailnet else "policy.json")
        limits = json.loads(policy.read_text())["limits"]
        assert limits["linkedEnvironments"] is bool(workspace.tailnet)
        assert (
            limits["providers"]["instances"]["codex"]["binaryPath"]
            == "/t3pod/opt/codex/bin/codex"
        )
        shutil.rmtree(bridge)
        expected = json.loads((plan.folder / "expected.json").read_text())
        assert ["/etc/t3code/policy.json", "bind", str(policy), False] in expected[
            "mounts"
        ]
        assert list(map(list, reuse.call_args.args[0]["mounts"])) == expected["mounts"]
        mounts = {
            (dest, source, rw)
            for dest, _, source, rw in expected["mounts"]
            if dest.startswith((target, plan.home)) and not dest.endswith("/.t3")
        }
        return mounts, expected["tmpfs"], popen.call_args.args[0][-1]

    def shared(folder: Path) -> set[tuple[Any, ...]]:
        names = (".codex", ".claude", ".claude.json")
        return {
            (target, str(folder), True),
            (f"{target}/bashrc", str(folder / "bashrc"), False),
            (f"{target}/inputrc", str(folder / "inputrc"), False),
            *((f"{plan.home}/{name}", str(folder / name), True) for name in names),
        }

    workspace.tailnet = ["nas.example-tailnet.ts.net:443"]
    launch(None)
    workspace.tailnet = []
    tmpfs = [HOME, "/var/devcontainer"] if strict else []
    for folder in (login, work):
        assert launch(folder)[:2] == (shared(folder), tmpfs)
        assert not (folder / "zshrc").exists()  # t3-pod itself creates no files.
    assert old.read_text() == "old"
    # Without the folder, a read-only system still needs somewhere for history.
    assert launch(None)[:2] == (set(), [*tmpfs, target] if strict else [])

    other = root / "other.env"
    other.touch()
    mounts, _, start = launch(login, other)
    assert mounts == shared(login) | {(f"{plan.home}/.env", str(other), False)}
    assert f"[ ! -e {target}/.env ] || ln -sfn {target}/.env ~/.env; " in start
    env = login / ".env"
    env.touch()
    assert launch(login, env)[0] == shared(login) | {
        (f"{target}/.env", str(env), False)
    }
    hidden = (f"{target}/.env", "/dev/null", False)
    assert launch(login)[0] == shared(login) | {hidden}
    assert launch(None, other)[0] == {(f"{target}/.env", str(other), False)}

    # Other projects get the provider files and .env only.
    plan.replaced = None
    mounts, tmpfs_now, _ = launch(login, env)
    files = {m for m in shared(login) if not m[0].startswith(target)}
    assert mounts == files | {(f"{target}/.env", str(env), False)}
    assert tmpfs_now == tmpfs and launch(None)[1] == tmpfs


@pytest.mark.parametrize("kind", ["linked", "external", "config"])
def test_kept_container_tracks_inputs(project: Path, kind: str):
    _, plan = make_plan(project)
    target = project.parent / "outside"
    target.write_text("first")
    if kind == "external":
        plan.config["build"]["dockerfile"] = "../../outside"
    elif kind == "linked":
        dockerfile = project / "Dockerfile"
        dockerfile.unlink()
        dockerfile.symlink_to(target)
    else:
        (project / ".devcontainer/script").symlink_to(target)
    before = plan.fingerprint()
    (project / "source.py").touch()
    assert plan.fingerprint() == before
    target.write_text("second")
    assert plan.fingerprint() != before


def test_repeated_review_flags_config_changes(
    project: Path, capsys: pytest.CaptureFixture[str]
):
    _, plan = make_plan(project)
    plan.config["initializeCommand"] = "./init.sh"
    with patch("builtins.input", return_value="y"):
        plan.approve(False)
        plan.approve(False)
        assert "Review devcontainer" in capsys.readouterr().out
        for path in (plan.file, project / "Dockerfile", plan.file.parent / "init.sh"):
            path.write_text("changed")
            plan.approve(False)
            assert "Changed devcontainer" in capsys.readouterr().out
        with pytest.raises(ValueError, match="every launch"):
            plan.approve(True)


def test_fingerprint_ignores_resolved_host_values(project: Path):
    _, plan = make_plan(project)
    before = plan.approval_inputs()
    plan.config["remoteEnv"] = {"DISPLAY": ":99"}
    assert plan.approval_inputs() == before
    (project / ".devcontainer/devcontainer.json").write_text('{"x": 1}')
    assert plan.approval_inputs() != before


def test_changed_dockerfile_launch_error(
    project: Path, capsys: pytest.CaptureFixture[str]
):
    workspace, plan = make_plan(project, strict=True)
    args = [
        "shell",
        "--devcontainer",
        "--show-access",
        "--strict",
        "--config-profile",
        "test-b",
        "--no-gh-auth",
    ]
    with (
        patch.object(cli, "Workspace", return_value=workspace),
        patch.object(cli, "podman", return_value="true"),
        patch.object(cli, "workspace_image"),
        patch.object(workspace, "kept", return_value=False),
        patch.object(devcontainer, "plan", return_value=plan),
        patch.object(cli, "launch", return_value=0) as launch,
        patch("builtins.input", return_value="y") as ask,
    ):
        assert cli.main(args) == 0
        assert ask.call_count == 2
        out = capsys.readouterr().out
        assert out.index("host commands and build") < out.index(
            "Strict mode: read-only system"
        )
        assert out.count("Project devcontainer:") == 1
        assert "Container user: uid 1000" in out and "Git metadata" not in out
        (project / "Dockerfile").write_text("FROM other\n")
        assert cli.main([*args, "--yes"]) == 1
        launch.assert_called_once()
        assert ask.call_count == 2
        out, err = capsys.readouterr()
        assert not out
        assert err.startswith("\n\nt3-pod: error: ")
        assert "build inputs changed" in err and "Launch without --yes" in err


def test_yes_refuses_changed_inputs(project: Path):
    _, plan = make_plan(project)
    with patch("builtins.input", return_value="y"):
        plan.approve(False)
    record = plan.state / "devcontainer-approval"
    approved = record.read_text()
    (project / "Dockerfile").write_text("FROM other\n")
    with pytest.raises(ValueError, match="without --yes"):
        plan.approve(True)
    assert record.read_text() == approved


@pytest.mark.parametrize(
    "flags",
    [
        ["--privileged"],
        ["--cap-add", "ALL"],
        ["--security-opt", "label=type:spc_t"],
        ["--device", "/dev/fuse"],
        ["--user", "ubuntu"],
        ["-u", "root"],
        ["-u", "0"],
    ],
)
def test_exec_flags_refused(folder: Path, flags: list[str]):
    cid = "c" * 64
    (folder / "checked").write_text(cid)
    (folder / "relays").touch()
    with pytest.raises(ValueError):
        engine.guarded(folder, ["exec", "-i", *flags, cid, "/bin/sh"])


def test_exec_flags_from_cli_allowed(folder: Path):
    cid = "c" * 64
    (folder / "checked").write_text(cid)
    (folder / "relays").touch()
    args = ["exec", "-i", "-t", "-u", "ubuntu", "-e", "A=b c", "-w", "/w", cid, "sh"]
    assert engine.guarded(folder, args) == args


def test_extra_mount_inside_parent_refused_before_approval(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    sibling = project.parent / "sibling"
    sibling.mkdir()
    workspace, plan = make_plan(project)
    monkeypatch.setattr(cli, "Workspace", MagicMock(return_value=workspace))
    monkeypatch.setattr(devcontainer, "plan", MagicMock(return_value=plan))
    store = {k: str(project.parent.parent / k) for k in ("graphRoot", "runRoot")}
    store["volumePath"] = str(project.parent.parent / "volumes")
    monkeypatch.setattr(runtime, "podman", MagicMock(return_value=json.dumps(store)))
    with (
        patch.object(cli, "podman", return_value="true"),
        patch.object(plan, "approve") as approve,
        patch.object(cli, "workspace_image"),
    ):
        status = cli.main(
            ["shell", "--devcontainer", "--isolated", "--mount", str(sibling)]
        )
    assert status == 1
    approve.assert_not_called()
    assert "overlapping mount" in capsys.readouterr().err


def outcome(cid: str) -> str:
    return "log line\n" + json.dumps({"outcome": "success", "containerId": cid})


def test_up_requires_the_validated_container(project: Path):
    _, plan = make_plan(project)
    cid = "c" * 64
    (plan.folder / "checked").write_text(cid)
    ok = subprocess.CompletedProcess([], 0, outcome(cid))
    with patch.object(subprocess, "run", return_value=ok) as run:
        assert plan.up() == cid
    assert run.call_args.kwargs["stdout"] == subprocess.PIPE
    assert "stderr" not in run.call_args.kwargs
    other = subprocess.CompletedProcess([], 0, outcome("d" * 64))
    with (
        patch.object(subprocess, "run", return_value=other),
        pytest.raises(ValueError, match="failed"),
    ):
        plan.up()
    (plan.folder / "refusal").write_text("Unsafe devcontainer configuration")
    with (
        patch.object(subprocess, "run", return_value=ok),
        pytest.raises(ValueError, match="Unsafe"),
    ):
        plan.up()


def note(events: list[str]) -> Callable[..., None]:
    def append(*_: object) -> None:
        events.append("rm")

    return append


@pytest.mark.parametrize("error", [ValueError("boom"), KeyboardInterrupt()])
def test_container_removed_on_failure(project: Path, error: BaseException):
    workspace, plan = make_plan(project)
    (project.parent / "bridge").mkdir()
    removed: list[str] = []
    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse", side_effect=note(removed)),
        patch.object(workspace, "finish", side_effect=note(removed)),
        patch.object(plan, "up", side_effect=error),
        pytest.raises(type(error)),
    ):
        with plan.container(workspace, project.parent / "bridge", None, None, ()):
            pass
    assert removed == ["rm", "rm"]
    assert not workspace.record.exists()


@pytest.mark.parametrize("reused", [False, True])
@pytest.mark.parametrize("unsafe", [False, True])
def test_failed_launch_keeps_only_a_safe_reused_container(
    project: Path, reused: bool, unsafe: bool
):
    workspace, plan = make_plan(project)
    (project.parent / "bridge").mkdir()
    (plan.folder / "unsafe").touch()  # From an earlier launch.

    def up() -> str:
        info = inspection()
        info["Name"] = info["Config"]["Labels"][engine.LABEL] = plan.name
        with (
            patch.object(engine, "podman", return_value=json.dumps([info])),
            patch.object(hardening, "check", return_value=not unsafe),
            patch.object(hardening, "check_mounts"),
        ):
            engine.guarded(plan.folder, ["start", "abc"])
        raise ValueError("hook failed")

    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse", return_value=reused),
        patch.object(workspace, "finish") as finish,
        patch.object(plan, "up", side_effect=up),
        pytest.raises(ValueError, match="Unsafe" if unsafe else "hook failed"),
        plan.container(workspace, project.parent / "bridge", None, None, ()),
    ):
        pass
    finish.assert_called_once_with(False, reused and not unsafe)


@pytest.mark.parametrize("shared", [False, True])
def test_container_lifecycle(project: Path, shared: bool):
    workspace, plan = make_plan(project, strict=True)
    workspace.named("ibek-pod")
    bridge = project.parent / "bridge"
    bridge.mkdir()
    cid = "c" * 64
    events: list[str] = []
    t3 = MagicMock(pid=12345)
    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse", side_effect=note(events)) as reuse,
        patch.object(workspace, "finish", side_effect=note(events)),
        patch.object(plan, "up", side_effect=lambda: events.append("up") or cid),
        patch.object(subprocess, "Popen", return_value=t3) as popen,
        patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        ),
        patch.object(devcontainer.os, "killpg") as kill,
    ):
        profile = project.parent.parent / "login" if shared else None
        with plan.container(workspace, bridge, profile, None, ()) as running:
            assert running == cid
            assert workspace.record.read_text() == cid
            events.append("session")
    assert events == ["rm", "up", "session", "rm"]
    kill.assert_called_once()
    start = popen.call_args.args[0][-1]
    assert "export NODE_USE_ENV_PROXY=1; exec t3 " in start
    assert all(f"skills/{name}" in start for name in devcontainer.SKILL_NAMES)
    assert "~/.agents/skills" in start
    assert ("~/.claude/skills" in start) != shared
    if profile:
        assert not (profile / ".claude/skills").exists()
        for name in devcontainer.SKILL_NAMES:
            assert (bridge / name / "SKILL.md").readlink() == Path(
                f"/t3pod/etc/codex/skills/{name}/SKILL.md"
            )
    override = json.loads((plan.folder / "override.json").read_text())
    assert set(hardening.run_args(True)) <= set(override["runArgs"])
    run = override["runArgs"]
    assert "--userns=keep-id:uid=1000,gid=1000" in run and "--user=1000:1000" in run
    assert f"--tmpfs={HOME}:rw,mode=700,U" in run and "IS_SANDBOX=1" not in run
    assert override["remoteUser"] == "ubuntu"
    # Agents learn which pod they are in. A renamed pod is recreated.
    assert override["containerEnv"] == {
        "GIT_AUTHOR_NAME": "Ada",
        "T3_POD_NAME": "ibek-pod",
        "T3_POD_PROJECT": str(workspace.project),
    }
    assert reuse.call_args.args[0]["pod name"] == "ibek-pod"
    expected = json.loads((plan.folder / "expected.json").read_text())
    assert ["/t3pod", "image", "imageid", False] in expected["mounts"]
    for name in devcontainer.SKILL_NAMES:
        target = f"/etc/claude-code/.claude/skills/{name}"
        mount = [target, "bind", str(bridge / name), False]
        assert (mount in expected["mounts"]) == shared


def test_t3_failure_points_at_log(project: Path):
    workspace, plan = make_plan(project)
    bridge = project.parent / "bridge"
    bridge.mkdir()
    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse"),
        patch.object(workspace, "finish"),
        patch.object(plan, "up", return_value="c" * 64),
        patch.object(subprocess, "Popen", return_value=MagicMock(pid=1)),
        patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 7)
        ),
        patch.object(devcontainer.os, "killpg"),
        pytest.raises(ValueError, match="t3.log"),
    ):
        with plan.container(workspace, bridge, None, None, ()):
            pass


def test_t3_log_kept_for_one_relaunch(project: Path):
    workspace, plan = make_plan(project)
    bridge = project.parent / "bridge"
    bridge.mkdir()
    (workspace.state / "t3.log").write_text("previous session")
    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse"),
        patch.object(workspace, "finish"),
        patch.object(plan, "up", return_value="c" * 64),
        patch.object(subprocess, "Popen", return_value=MagicMock(pid=1)),
        patch.object(devcontainer.hardening, "ready", return_value=True),
        patch.object(devcontainer.os, "killpg"),
    ):
        with plan.container(workspace, bridge, None, None, ()):
            pass
    assert (workspace.state / "t3.log.1").read_text() == "previous session"
    assert (workspace.state / "t3.log").read_text() == ""


def test_rc_bridge_hooks(tmp_path: Path):
    """The bridge script gives the user root's terminal-config and rc hooks."""
    import tarfile

    source = tmp_path / "source"
    source.mkdir()
    ensure = source / "ensure-user-terminal-config.sh"
    ensure.write_text("cp /root/terminal-config/bashrc-template x\n")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        tar.add(source, ".")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bashrc").write_text("# image bashrc\n")
    subprocess.run(
        ["sh", "-ec", engine.HOOKS],
        input=data.getvalue(),
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        check=True,
    )
    copied = home / "terminal-config/ensure-user-terminal-config.sh"
    assert f"{home}/terminal-config/bashrc-template" in copied.read_text()
    bashrc = (home / ".bashrc").read_text().splitlines()
    assert bashrc[0] == "# image bashrc"
    assert bashrc[-2:] == [str(copied), "source ${USER_TERMINAL_CONFIG}/bashrc"]
    zshrc = (home / ".zshrc").read_text().splitlines()
    assert zshrc[-1] == "source ${USER_TERMINAL_CONFIG}/zshrc"


def test_rc_bridge_skips_other_images():
    with (
        patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 1)
        ) as run,
        patch.object(subprocess, "Popen") as popen,
    ):
        engine.bridge("c" * 64, HOME)
    assert run.call_args.args[0][-1].endswith("ensure-user-terminal-config.sh")
    popen.assert_not_called()


def test_root_mode_plan(project: Path):
    workspace, plan = make_plan(project)
    assert not plan.strict
    assert plan.override([])["remoteUser"] == "root"
    bridge = project.parent / "bridge"
    bridge.mkdir()
    with (
        patch.object(devcontainer, "workspace_image", return_value="imageid"),
        patch.object(workspace, "reuse"),
        patch.object(workspace, "finish"),
        patch.object(plan, "up", side_effect=ValueError("stop")),
        pytest.raises(ValueError),
    ):
        with plan.container(workspace, bridge, None, None, ()):
            pass
    run = json.loads((plan.folder / "override.json").read_text())["runArgs"]
    assert "IS_SANDBOX=1" in run and "--read-only" not in run
    assert "--cap-drop=all" in run
    assert "--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID,SETFCAP" in run
    assert "--user=0:0" in run
    assert not any(a.startswith(("--userns", "--tmpfs")) for a in run)
    assert json.loads((plan.folder / "expected.json").read_text())["strict"] is False


@pytest.mark.parametrize(
    ("args", "env", "mounts", "dropped"),
    [
        (["--security-opt=label=disable"], {}, [], []),
        (["--security-opt", "label=type:container_runtime_t"], {}, [], []),
        (["--net=host", "--network", "host"], {}, [], ["--net=host", "--network=host"]),
        (["--device=/dev/net/tun"], {}, [], []),
        (["--security-opt=unmask=/proc/*"], {}, [], ["--security-opt=unmask=/proc/*"]),
        (["-e", "IOC=X", "--env=A=b=c"], {"IOC": "X", "A": "b=c"}, [], []),
        (
            ["-v", "/data:/data:ro,z", "--volume=cache:/cache"],
            {},
            [
                {
                    "type": "bind",
                    "source": "/data",
                    "target": "/data",
                    "readonly": True,
                },
                {"type": "volume", "source": "cache", "target": "/cache"},
            ],
            [],
        ),
        (["--mount", "type=bind,src=/x,dst=/y"], {}, ["type=bind,src=/x,dst=/y"], []),
    ],
)
def test_run_args_rules(
    args: list[str], env: dict[str, str], mounts: list[Any], dropped: list[str]
):
    assert devcontainer.run_args(args) == (env, mounts, dropped)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--privileged"], "--privileged"),
        (["--cap-add=SYS_ADMIN"], "--cap-add"),
        (["--network=bridge"], "--network=bridge"),
        (["--device=/dev/fuse"], "/dev/fuse"),
        (["--security-opt=seccomp=unconfined"], "seccomp"),
        (["-e", "HTTPS_PROXY=http://x"], "HTTPS_PROXY"),
        (["-e", "T3_POD_SHARED=1"], "T3_POD_SHARED"),
        (["--env=DOCKER_HOST=unix:///run/user/1/podman/podman.sock"], "socket"),
        (["-v", "/x:/y:shared"], "options"),
        (["-e"], "Missing"),
    ],
)
def test_run_args_refused(args: list[str], message: str):
    with pytest.raises(ValueError, match=message):
        devcontainer.run_args(args)


def test_run_args_mounts_are_reviewed(project: Path, monkeypatch: pytest.MonkeyPatch):
    runtime_dir = project.parent.parent / "run"
    (runtime_dir / "podman").mkdir(parents=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
    data = configuration(project)
    data["configuration"]["runArgs"] = ["-v", f"{runtime_dir}:{runtime_dir}"]
    with pytest.raises(ValueError, match="socket"):
        make_plan(project, data)
    data["configuration"]["runArgs"] = ["-v", "shared2:/c2", "-e", "IOC=X"]
    workspace, plan = make_plan(project, data)
    assert ("shared2", f"{workspace.name}-cache-shared2", "/c2") in plan.volumes
    assert plan.override([])["containerEnv"] == {"IOC": "X"}
    data["configuration"]["containerEnv"] = {"HOME": "/x"}
    with pytest.raises(ValueError, match="HOME"):
        make_plan(project, data)


def test_project_no_proxy_keeps_loopback(project: Path):
    """A project's own NO_PROXY would replace t3-pod's and send T3's MCP
    requests to the broker."""
    data = configuration(project)
    data["configuration"]["containerEnv"] = {"NO_PROXY": ".diamond.ac.uk"}
    data["configuration"]["runArgs"] = ["-e", "no_proxy="]
    _, plan = make_plan(project, data)
    assert plan.override([])["containerEnv"] == {
        "NO_PROXY": ".diamond.ac.uk,127.0.0.1,localhost,::1",
        "no_proxy": "127.0.0.1,localhost,::1",
    }


def test_mounts_containing_home_are_refused(
    project: Path, monkeypatch: pytest.MonkeyPatch
):
    with monkeypatch.context() as patched:
        patched.setattr(Path, "home", lambda: project.parent)
        with pytest.raises(ValueError, match="contains your home"):
            make_plan(project)
    monkeypatch.setattr(Path, "home", lambda: project.parent.parent / "elsewhere")
    data = configuration(project)
    data["configuration"]["mounts"][0]["source"] = str(devcontainer.STATE)
    with pytest.raises(ValueError, match="even read-only"):
        make_plan(project, data)

    data["configuration"]["mounts"][0]["source"] = str(
        devcontainer.STATE / "demo/tailscale"
    )
    with pytest.raises(ValueError, match="even read-only"):
        make_plan(project, data)


def test_runtime_folder_as_podman_run_root(
    project: Path, monkeypatch: pytest.MonkeyPatch
):
    """DLS hosts set runRoot to XDG_RUNTIME_DIR, which also holds bindfs views."""
    run = project.parent.parent / "run"
    store = {"graphRoot": "/graph", "volumePath": "/graph/volumes"}
    store |= {"runRoot": str(run), "graphDriverName": "overlay"}
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run))
    monkeypatch.setattr(runtime, "podman", MagicMock(return_value=json.dumps(store)))
    monkeypatch.setattr(devcontainer, "container_storage", runtime.container_storage)
    data = configuration(project)
    mount = data["configuration"]["mounts"][0]
    mount["source"] = str(run / "dls-ro/dls_sw")
    _, plan = make_plan(project, data)
    assert (run / "dls-ro/dls_sw", "/user-terminal-config", True) in plan.binds
    for source in (run / "overlay-containers/x", run / "libpod"):
        mount["source"] = str(source)
        with pytest.raises(ValueError, match="Podman's storage"):
            make_plan(project, data)


@pytest.mark.parametrize(
    "name", ["docker", "gcr", "gnupg", "keyring", "systemd", "t3-pod/x"]
)
def test_runtime_socket_folders_are_refused(
    project: Path, monkeypatch: pytest.MonkeyPatch, name: str
):
    run = project.parent.parent / "run"
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run))
    data = configuration(project)
    mount = data["configuration"]["mounts"][0]
    mount |= {"source": str(run / name), "readonly": True}
    with pytest.raises(ValueError, match="exposes sockets"):
        make_plan(project, data)


def test_mounts_overlapping_podman_storage_are_refused(project: Path):
    data = configuration(project)
    storage = devcontainer.container_storage()[0]
    data["configuration"]["mounts"][0]["source"] = str(storage / "volumes")
    with pytest.raises(ValueError, match="Podman's storage"):
        make_plan(project, data)


@pytest.mark.parametrize(
    ("dedicated", "replaced", "isolated"),
    [
        (True, False, False),
        (False, False, True),
        (False, False, False),
        (False, True, True),
        (False, True, False),
    ],
)
@pytest.mark.parametrize("strict", [False, True])
def test_verifier_launch_settings(
    project: Path,
    strict: bool,
    dedicated: bool,
    replaced: bool,
    isolated: bool,
    capsys: pytest.CaptureFixture[str],
):
    """Run the image script against a simulated Codex namespace."""
    workspace, plan = make_plan(project, strict=strict)
    plan.folder_in_pod = "/workspaces"
    home, profile, env_file = plan.home, None, None
    config = "/user-terminal-config"
    if dedicated:
        home, config = "/root", "/root/.user-terminal-config"
    else:
        workspace.devcontainer = plan
        plan.replaced = config if replaced else None
    folder_shared = dedicated or (replaced and not isolated)
    # --strict --isolated has a temporary folder there.
    mounts = [config] if folder_shared or (replaced and strict) else []
    if not isolated:
        profile = project.parent / "profile"
        profile.mkdir()
        for name in ("zshrc", ".env", "work.env"):
            (profile / name).touch()
        env_file = profile / "work.env"
        names = ("zshrc", ".env", "work.env") if folder_shared else (".env",)
        mounts += [f"{config}/{n}" for n in names]
        mounts += [f"{home}/{n}" for n in (".codex", ".claude", ".claude.json")]
    bridge = project.parent / "bridge"
    verifier = runtime.ROOT / "t3_pod/image/verify-sandbox"
    uid = 1000 if strict else 0
    with workspace.verification(bridge, runtime.Policy(set()), profile, env_file):
        settings = (bridge / "verify.json").read_text()
        launch = json.loads(settings)
        folder = project.name if dedicated else "ibek"
        assert launch["workspace"] == f"/workspaces/{folder}"
        assert launch["pypi"] == "deny"
        assert Path(launch["sentinel"]).exists()
        files = {
            "/egress/verify.json": settings,
            "/proc/self/status": "CapEff: 0\nCapBnd: 0\nNoNewPrivs: 1\nSeccomp: 2",
            "/proc/1/comm": "tini" if dedicated else "sh",
            "/proc/self/mountinfo": "\n".join(
                f"1 0 0:1 / {path} rw" for path in (f"{home}/.t3", *mounts)
            ),
        }

        def read_text(path: Path) -> str:
            return files[str(path)]

        with (
            patch.dict(
                os.environ, CODEX_SANDBOX_NETWORK_DISABLED="1", SSH_AUTH_SOCK=""
            ),
            patch.object(Path, "read_text", read_text),
            patch.object(Path, "exists", return_value=False),
            patch.object(os, "getuid", return_value=uid),
            patch.object(os, "getgid", return_value=uid),
            patch.object(os, "listdir", return_value=["lo"]),
            patch.object(os, "statvfs", return_value=MagicMock(f_flag=os.ST_RDONLY)),
            patch("socket.socket", side_effect=PermissionError),
            pytest.raises(SystemExit) as exit_code,
        ):
            runpy.run_path(str(verifier))
        output = capsys.readouterr().out
        assert exit_code.value.code == 0, output
        assert "PASS T3 volume mounted" in output
        for name in ("zshrc", "work.env"):
            assert (f"PASS read-only {config}/{name}" in output) == folder_shared
        if not dedicated:
            assert "PASS devcontainer init visible" in output
            assert "PASS read-only /t3pod" in output
        assert "INCOMPLETE: Codex sandbox" in output
        assert "denied localhost" not in output
    with (
        patch.object(Path, "read_text", side_effect=FileNotFoundError),
        pytest.raises(SystemExit, match="INCOMPLETE: launch settings"),
    ):
        runpy.run_path(str(verifier))
