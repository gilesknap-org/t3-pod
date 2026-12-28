import contextlib
import fcntl
import io
import os
import pty
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from t3_pod import __version__, cli, devcontainer, runtime


def test_cli_version():
    cmd = [sys.executable, "-m", "t3_pod", "--version"]
    assert subprocess.check_output(cmd).decode().strip() == __version__


def test_grouped_help(capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--help"])
    assert exit_info.value.code == 0
    help_text = capsys.readouterr().out
    assert "[OPTIONS] [COMMAND] [ARGS...]" in help_text
    assert "{start,shell" not in help_text
    assert "Launch\n  start" in help_text
    assert "Workspace\n  window" in help_text
    assert "COMMAND --help for details)\n  https" in help_text
    assert "Network at launch:" in help_text
    assert "Tailscale identity" in help_text
    assert "Container and files:" in help_text
    assert "Provider settings:" in help_text
    assert "t3-pod --isolated claude" in help_text
    assert "\033" not in help_text


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    (tmp_path / "work/project").mkdir(parents=True)
    return runtime.Workspace(tmp_path / "work/project")


def test_terminal_commands_attach_with_arguments_unchanged(
    workspace: Any, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.delenv("CONTAINER_HOST", raising=False)
    monkeypatch.delenv("CONTAINER_CONNECTION", raising=False)

    def podman(*_: str) -> str:
        return "true"

    monkeypatch.setattr(cli, "podman", podman)
    ran: list[list[str]] = []

    def attach(_: object, command: list[str]) -> int:
        ran.append(command)
        return 3

    monkeypatch.setattr(cli, "attach", attach)
    base = ["--project", str(workspace.project)]
    with (workspace.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert cli.main([*base, "claude", "--resume", "--project", "x"]) == 3
        assert cli.main([*base, "codex", "exec", "--help"]) == 3
        assert cli.main([*base, "exec", "--", "tox", "-p"]) == 3
        assert cli.main(["shell", *base]) == 3
        assert ran == [
            ["claude", "--resume", "--project", "x"],
            ["codex", "exec", "--help"],
            ["tox", "-p"],
            None,
        ]
        # A running session keeps the options it started with.
        with pytest.raises(SystemExit):
            cli.main([*base, "--strict", "shell"])
    with pytest.raises(SystemExit):
        cli.main([*base, "exec", "--"])


def test_option_values_are_not_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    monkeypatch.chdir(tmp_path)
    Path("codex").mkdir()
    monkeypatch.delenv("CONTAINER_HOST", raising=False)
    monkeypatch.delenv("CONTAINER_CONNECTION", raising=False)

    def podman(*_: str) -> str:
        return "true"

    seen: list[Any] = []

    def prepare(_: object, opts: Any, yes: bool) -> None:
        seen.append(opts)

    monkeypatch.setattr(cli, "podman", podman)
    monkeypatch.setattr(cli, "prepare", prepare)
    assert cli.main(["--project", "codex", "--strict"]) == 1
    assert (seen[-1].command, seen[-1].project, seen[-1].strict) == (
        "start",
        Path("codex"),
        True,
    )
    assert (
        cli.main(["--allow", "claude", "--strict", "shell", "--project", "codex"]) == 1
    )
    assert (seen[-1].command, seen[-1].allow, seen[-1].strict) == (
        "shell",
        ["claude"],
        True,
    )
    # --allow takes "claude" too here: the rest is an error, never dropped.
    with pytest.raises(SystemExit):
        cli.main(["--allow", "x", "claude", "--resume"])
    assert len(seen) == 2


def test_terminals_ignore_crashed_ones(workspace: Any, monkeypatch: pytest.MonkeyPatch):
    flock = fcntl.flock

    def nfs_flock(file: Any, operation: int):
        if operation & fcntl.LOCK_EX:
            assert file.writable()
        flock(file, operation)

    monkeypatch.setattr(fcntl, "flock", nfs_flock)
    folder = workspace.state / "terminals"
    assert workspace.terminals() == 0
    with workspace.attached():
        # A terminal that crashed left its file but holds no lock.
        (folder / "12345").touch()
        assert workspace.terminals() == 1
        assert not (folder / "12345").exists()
    assert workspace.terminals() == 0
    assert not any(folder.iterdir())


def test_owner_warns_before_cutting_off_terminals(
    workspace: Any, monkeypatch: pytest.MonkeyPatch
):
    asked: list[str] = []

    def answer(reply: str):
        def ask(prompt: str) -> str:
            asked.append(prompt)
            return reply

        return ask

    monkeypatch.setattr(cli, "ask", answer("y"))
    cli.release(workspace)
    assert not asked  # None attached: exit without asking.
    with contextlib.ExitStack() as terminal:
        terminal.enter_context(workspace.attached())
        cli.release(workspace)
        assert "disconnect 1 attached terminal?" in asked[-1]
        # Declining waits until the attached terminal exits.
        monkeypatch.setattr(cli, "ask", answer("n"))

        def detach(_: float) -> None:
            terminal.close()

        monkeypatch.setattr(cli.time, "sleep", detach)
        cli.release(workspace)
        assert workspace.terminals() == 0


def test_in_pod_uses_the_validated_container(workspace: Any):
    cid = "c" * 64
    assert cli.in_pod(workspace, cid, ["id"]) == ["podman", "exec", "-i", cid, "id"]
    (workspace.state / "devcontainer").mkdir()
    (workspace.state / "devcontainer/checked").write_text("d" * 64)
    assert cli.in_pod(workspace, cid, ["id"])[:2] == ["podman", "exec"]
    (workspace.state / "devcontainer/checked").write_text(cid)
    command = cli.in_pod(workspace, cid, ["id"])
    folder = workspace.state / "devcontainer"
    assert command[1:3] == [str(folder / "devcontainer.js"), "exec"]
    assert ["--docker-path", str(folder / "podman")] == command[3:5]
    assert command[-2:] == ["sh", "id"]
    assert devcontainer.running(workspace).label == devcontainer.engine.LABEL + (
        "=" + workspace.name
    )


@pytest.mark.parametrize("dedicated", [False, True])
def test_shell_prompt_tag(
    tmp_path: Path, dedicated: bool, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(cli, "TERMINAL_CONFIG", tmp_path / "config")
    command = cli.shell("a $(touch x) b", dedicated)
    shell = subprocess.run(
        command,
        input='echo "${PS1@P}"\n',
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PS1": "$ "},
    )
    assert "[t3-pod a $(touch x) b]" in shell.stdout
    assert not (tmp_path / "x").exists()


def test_shell_uses_zsh_with_a_zshrc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(cli, "TERMINAL_CONFIG", tmp_path)
    (tmp_path / "zshrc").touch()
    zsh = tmp_path / "zsh"
    zsh.write_text('#!/bin/sh\necho "$*|$SHELL|$T3_POD_TAG"\n')
    zsh.chmod(0o755)
    output = subprocess.check_output(
        cli.shell("a $(touch x) b", True),
        text=True,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
    )
    assert output == "-i|/usr/bin/zsh|[t3-pod a $(touch x) b]\n"


@pytest.mark.parametrize(
    ("tty", "plain"), [(False, False), (True, False), (True, True), (False, True)]
)
def test_launcher_messages(
    tty: bool,
    plain: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    from t3_pod import terminal

    if plain:
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: not tty)
    monkeypatch.setattr(sys, "stdin", io.StringIO("y\n"))
    print("build step\n" * 100, end="done")
    assert terminal.ask("Launch? [y/N] ") == "y"
    terminal.report_error("Failed")
    out, err = capsys.readouterr()
    assert "done\n\n" in out and "t3-pod: Launch? [y/N] " in out
    assert err.startswith("\n\n") and "t3-pod: error:" in err
    assert ("\033[" in out) == (tty and not plain)
    assert ("\033[" in err) == (not tty and not plain)


def test_missing_answer_does_not_approve(
    workspace: runtime.Workspace,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    from t3_pod import settings

    monkeypatch.setattr(cli, "Workspace", Mock(return_value=workspace))
    monkeypatch.setattr(cli, "podman", Mock(return_value="true"))
    monkeypatch.setattr(cli, "workspace_image", lambda: "image")
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    assert cli.main(["shell", "--isolated", "--no-gh-auth"]) == 1
    assert not settings.load(workspace)
    out, err = capsys.readouterr()
    assert out.endswith("[y/N] ")
    assert err.startswith("\n\nt3-pod: error: No answer received.")


def test_question_stays_on_terminal_with_redirected_stderr():
    master, slave = pty.openpty()
    try:
        os.write(master, b"y\n")
        env = os.environ.copy()
        env.pop("NO_COLOR", None)
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "from t3_pod.terminal import ask; assert ask('Proceed? ') == 'y'",
            ],
            stdin=slave,
            stdout=slave,
            stderr=subprocess.PIPE,
            env=env,
            timeout=5,
        )
        assert result.returncode == 0 and not result.stderr
        assert b"\033[1;36mt3-pod: Proceed? \033[0m" in os.read(master, 4096)
    finally:
        os.close(slave)
        os.close(master)


def test_pods_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CONTAINER_HOST", raising=False)
    monkeypatch.delenv("CONTAINER_CONNECTION", raising=False)
    monkeypatch.setattr(cli, "podman", Mock(return_value="true"))
    (tmp_path / "work/builder2ibek").mkdir(parents=True)
    assert cli.main(["list"]) == 0
    assert capsys.readouterr().out == "No pods yet. A launch names its pod.\n"
    work = runtime.Workspace(tmp_path / "work")
    work.named(mode="dedicated", root=str(work.project))
    tool = runtime.Workspace(tmp_path / "work/builder2ibek")
    tool.named(mode="devcontainer", root=str(work.project), writable_parent=True)
    cid = "c" * 64
    tool.record.write_text(cid)
    (tool.state / cid).mkdir()
    (tool.state / cid / "edit.grant").touch()
    monkeypatch.chdir(work.project)
    with (tool.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert cli.main(["list"]) == 0
        assert capsys.readouterr().out.splitlines() == [
            "NAME          STATE    MODE          LAUNCH FOLDER        "
            "MOUNTED ROOT       GITHUB",
            "builder2ibek  running  devcontainer  ~/work/builder2ibek  "
            "~/work (writable)  edit",
            "work          stopped  dedicated     ~/work               "
            "~/work             -",
        ]
        # The folder picks the dedicated pod, and names the other one.
        assert cli.main(["gh-auth", "--list"]) == 1
        err = capsys.readouterr().err
        assert (
            "Applying to pod work (dedicated). Pod builder2ibek (devcontainer) also "
            "mounts this folder; use --pod builder2ibek for it." in err
        )
        assert "No running session" in err
        # --pod selects that pod, without the warning.
        assert cli.main(["gh-auth", "--pod", "builder2ibek", "--list"]) == 1
        err = capsys.readouterr().err
        assert "Applying" not in err and "No running session" not in err
    assert cli.main(["status", "--pod", "builder2ibek"]) == 0
    assert capsys.readouterr().out.startswith(
        "Pod           builder2ibek (devcontainer, launched from "
        "~/work/builder2ibek, writable parent ~/work)\n"
        "Project       ~/work/builder2ibek\n"
    )
    assert cli.main(["status", "--pod", "nope"]) == 1
    assert "Known pods: builder2ibek, work" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["status", "--pod", "work", "--project", "."])
    with pytest.raises(SystemExit):
        cli.main(["status", "--name", "x"])


def test_joining_from_a_shared_folder_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    monkeypatch.delenv("CONTAINER_HOST", raising=False)
    monkeypatch.delenv("CONTAINER_CONNECTION", raising=False)
    monkeypatch.setattr(cli, "podman", Mock(return_value="true"))
    attach = Mock(return_value=0)
    monkeypatch.setattr(cli, "attach", attach)
    (tmp_path / "work/builder2ibek").mkdir(parents=True)
    work = runtime.Workspace(tmp_path / "work")
    work.named(mode="dedicated", root=str(work.project))
    tool = runtime.Workspace(tmp_path / "work/builder2ibek")
    tool.named(mode="devcontainer", root=str(work.project), writable_parent=True)
    monkeypatch.chdir(work.project)
    with (
        (tool.state / "lock").open("w") as other,
        (work.state / "lock").open("w") as own,
    ):
        fcntl.flock(other, fcntl.LOCK_EX)
        fcntl.flock(own, fcntl.LOCK_EX)
        for command in (["shell"], ["claude"], ["codex"], ["exec", "--", "true"]):
            assert cli.main(command) == 0
            assert (
                "Applying to pod work (dedicated). Pod builder2ibek (devcontainer) "
                "also mounts this folder; use --pod builder2ibek for it."
            ) in capsys.readouterr().err
        assert cli.main(["shell", "--pod", "work"]) == 0
        assert cli.main(["shell", "--project", str(work.project)]) == 0
        assert not capsys.readouterr().err
    assert attach.call_count == 6
