import argparse
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from t3_pod import cli, runtime, settings
from t3_pod.runtime import Workspace
from t3_pod.settings import LaunchOptions, access, confirm, keep, resolve_launch

from .test_extra_mounts import storage  # noqa: F401  # pyright: ignore


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def flags(**values: object) -> argparse.Namespace:
    return argparse.Namespace(**values)


def workspace(tmp_path: Path) -> Workspace:
    space = Workspace.__new__(Workspace)
    space.name = "t3-pod-test"
    space.state = tmp_path / "state"
    space.state.mkdir(exist_ok=True)
    return space


def approve(space: Workspace, options: LaunchOptions, yes: bool = False) -> bool:
    return confirm(
        space, options, access(options, ["Dedicated image"]), yes, lambda: None
    )


def test_flags_replace_saved_options(
    tmp_path: Path, home: Path, capsys: pytest.CaptureFixture[str]
):
    space = workspace(tmp_path)
    given = resolve_launch(flags(mount=[Path("~/data")], strict=True), space)
    assert given == LaunchOptions(mount=[str(home / "data")], strict=True)
    assert not given.saved
    assert approve(space, given, yes=True)
    again = resolve_launch(flags(mount=[], yes=True), space)
    assert again == given and again.saved
    assert not capsys.readouterr().out
    # Any launch option replaces all the saved ones.
    other = resolve_launch(flags(allow=["PyPI.org"]), space)
    assert other == LaunchOptions(allow=["pypi.org"])
    assert not capsys.readouterr().out


def test_damaged_record_is_ignored(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    space = workspace(tmp_path)
    for text in ("{", "[]", '{"options": {"bad": 1}, "approved": []}'):
        (space.state / settings.RECORD).write_text(text)
        assert not resolve_launch(flags(), space).saved
        assert "ignoring unreadable" in capsys.readouterr().err


def test_host_defaults(tmp_path: Path, host_config: Path):
    space = workspace(tmp_path)
    host_config.write_text('allow = ["github.com"]\nallow-ip = ["10.0.0.1:22"]\n')
    options = resolve_launch(flags(allow=["pypi.org"], dedicated=True), space)
    assert options.allow == ["github.com", "pypi.org"]
    assert options.allow_ip == ["10.0.0.1:22"]
    assert options.devcontainer is False
    # Saved without the defaults, so a config change applies to every project.
    assert options.own == LaunchOptions(allow=["pypi.org"], devcontainer=False)
    host_config.write_text("strict = true\n")
    with pytest.raises(ValueError, match="'strict'"):
        resolve_launch(flags(), space)


def test_confirm_only_when_access_changes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    space = workspace(tmp_path)
    with patch("builtins.input", return_value="n") as ask:
        assert not approve(space, resolve_launch(flags(), space))
        assert not (space.state / settings.RECORD).exists()
        ask.return_value = "y"
        assert approve(space, resolve_launch(flags(), space))
        assert "Start and remember these settings?" in capsys.readouterr().out
        assert approve(space, resolve_launch(flags(), space))
        assert ask.call_count == 2
        assert not capsys.readouterr().out
        # Dropping a protective option asks too.
        for change in ({"mount": ["/x"]}, {"strict": True}, {"mount_rw": ["/x"]}):
            assert approve(space, resolve_launch(flags(**change), space))
            out = capsys.readouterr().out
            assert "Access changed" in out and "Added:" in out
        # Shown in the shared wording, though stored as first approved.
        assert approve(space, resolve_launch(flags(allow=["a.org"]), space))
        out = capsys.readouterr().out
        assert f"Removed: HTTPS destinations: {settings.OPEN}\n" in out
        assert approve(space, resolve_launch(flags(mount_rw=["/x"]), space))
        assert (
            f"Added: HTTPS destinations: {settings.OPEN}\n" in capsys.readouterr().out
        )
        # A plain launch reuses the saved, approved options.
        assert approve(space, resolve_launch(flags(), space))
        assert ask.call_count == 7
    record = settings.load(space) or {}
    assert record["options"]["mount_rw"] == ["/x"]
    assert record["approved"] == [
        "HTTPS destinations: public IPv4 hosts",
        "Root with a kept writable system",
        "Dedicated image",
        "Writable mount '/x'",
    ]


def test_keep_live_grants(
    tmp_path: Path, host_config: Path, capsys: pytest.CaptureFixture[str]
):
    space = workspace(tmp_path)
    host_config.write_text('allow = ["github.com"]\n')
    options = resolve_launch(flags(allow=["pypi.org"]), space)
    assert approve(space, options, yes=True)
    unchanged: dict[str, list[str] | None] = {
        "allow": options.allow,
        "allow_ip": [],
        "forward": [],
    }
    live: dict[str, list[str] | None] = {
        "allow": ["github.com", "pypi.org", "example.org"],
        "allow_ip": ["10.0.0.1:22"],
        "forward": ["8000:8001"],
    }
    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("builtins.input", return_value="y") as ask,
    ):
        keep(space, options, unchanged, ["Dedicated image"])
        ask.assert_not_called()
        # A grant made after launch survives the network save.
        settings.save(space, LaunchOptions(gh_auth=["edit"]), [])
        keep(space, options, live, ["Dedicated image"])
        ask.assert_called_once_with()
    out = capsys.readouterr().out
    assert out.startswith("\n\nt3-pod: Grants changed during this session\n\n  ")
    assert out.endswith("\n\nKeep these for next time? [y/N] ")
    assert "Added HTTPS host example.org" in out and "github.com" not in out
    # The host defaults are not copied into the project's options.
    record = settings.load(space) or {}
    assert record["options"]["allow"] == ["example.org", "pypi.org"]
    kept = resolve_launch(flags(), space)
    assert kept.allow == ["example.org", "github.com", "pypi.org"]
    assert kept.forward == ["8000:8001"]
    assert (kept.allow_ip, kept.gh_auth) == (["10.0.0.1:22"], ["edit"])
    # Approved when kept, so the next launch does not ask again.
    with patch("builtins.input") as ask:
        assert approve(space, kept)
        ask.assert_not_called()
    with (
        patch("sys.stdin.isatty", return_value=False),
        patch("builtins.input") as ask,
    ):
        keep(space, kept, unchanged, ["Dedicated image"])
        ask.assert_not_called()
    with (
        patch("sys.stdin.isatty", return_value=True),
        patch("builtins.input", return_value="n"),
    ):
        keep(space, kept, {**live, "allow": []}, ["Dedicated image"])
    assert "pypi.org -> All destinations denied" in capsys.readouterr().out


def test_plain_launch_reuses_saved_options(
    tmp_path: Path,
    storage: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    monkeypatch.chdir(tmp_path)
    for name in ("repo", "data"):
        Path(name).mkdir()
    with (
        patch.object(cli, "podman", return_value="true"),
        patch("builtins.input", return_value="y") as ask,
        patch.object(cli, "workspace_image"),
        patch.object(cli, "launch", return_value=0) as launch,
    ):

        def mounts():
            return launch.call_args.args[1].mounts

        args = ["shell", "--project", "repo", "--isolated", "--no-gh-auth"]
        assert cli.main([*args, "--mount", "data"]) == 0
        assert ask.call_count == 1
        assert mounts() == ((tmp_path / "data", False),)
        out = capsys.readouterr().out
        assert "Logins are lost when the container is recreated." in out
        assert out.startswith("\n\nt3-pod: Start workspace\n\n")
        assert "\n\nStart and remember these settings?" in out
        space = Workspace(Path("repo"))
        record = settings.load(space) or {}
        # No devcontainer: asked once there is one.
        assert record["options"]["devcontainer"] is None
        assert cli.main(["shell", "--project", "repo"]) == 0
        assert ask.call_count == 1
        assert mounts() == ((tmp_path / "data", False),)
        assert not capsys.readouterr().out
        assert cli.main(["shell", "--project", "repo", "--show-access"]) == 0
        assert ask.call_count == 1
        assert mounts() == ((tmp_path / "data", False),)
        out = capsys.readouterr().out
        assert "HTTPS destinations: Fully open: any public host" in out
        assert "'/mnt/data' (read-only)" in out
        # A saved devcontainer whose config was removed: asked again later.
        record["options"]["devcontainer"] = True
        settings.save(space, LaunchOptions(**record["options"]), record["approved"])
        assert cli.main(["shell", "--project", "repo"]) == 0
        assert (settings.load(space) or {})["options"]["devcontainer"] is None
        # Dropping a mount needs approval independently of GitHub.
        assert cli.main(["shell", "--project", "repo", "--isolated"]) == 0
        assert ask.call_count == 2
        out = capsys.readouterr().out
        assert "Apply and remember these changes" in out
        assert f"Removed: Read-only mount {str(tmp_path / 'data')!r}" in out
        assert "GitHub" not in str(settings.load(space))
        assert cli.main(["reset", "--project", "repo"]) == 0
        assert cli.main(["shell", "--project", "repo", "--isolated"]) == 0
        assert ask.call_count == 3
        assert mounts() == ()


def test_missing_gh_grant_excluded_from_exit_prompt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    cid = "c" * 64
    (tmp_path / cid).mkdir()
    space = MagicMock(state=tmp_path, devcontainer=None)
    space.terminals.return_value = 0
    broker = MagicMock()
    broker.policy.rules = None

    @contextmanager
    def session(*args: Any) -> Generator[tuple[str, Any, Any]]:
        yield cid, broker, MagicMock(grants={})

    space.session = session
    options = LaunchOptions(gh_auth=["edit"])
    prepared = cli.Prepared(options, None, (), None, None, (), ["edit"], [])
    with (
        patch.object(cli, "grant_profiles", side_effect=ValueError("No token")),
        patch.object(cli.subprocess, "call", return_value=0),
        patch.object(cli, "keep") as offer,
    ):
        assert cli.launch(space, prepared, False, ["true"]) == 0
    assert "gh_auth" not in offer.call_args.args[2]
    assert "edit not applied (No token)" in capsys.readouterr().err


def test_switching_to_devcontainer_asks(
    tmp_path: Path,
    storage: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.chdir(tmp_path)
    Path("repo").mkdir()
    plan = MagicMock(workspace=(tmp_path, "/workspaces", False), binds=[])
    plan.file = tmp_path / "repo/.devcontainer/devcontainer.json"
    with (
        patch.object(cli, "podman", return_value="true"),
        patch("builtins.input", return_value="y") as ask,
        patch.object(cli, "workspace_image"),
        patch.object(cli, "launch", return_value=0),
        patch.object(cli.devcontainer, "config_file", return_value=plan.file),
        patch.object(cli.devcontainer, "plan", return_value=plan),
    ):
        args = ["shell", "--project", "repo", "--isolated", "--no-gh-auth"]
        assert cli.main([*args, "--dedicated", "--name", "tool"]) == 0
        assert (Workspace(Path("repo")).pod() or {})["mode"] == "dedicated"
        assert cli.main([*args, "--dedicated"]) == 0
        assert ask.call_count == 1
        assert cli.main([*args, "--devcontainer"]) == 0
        assert ask.call_count == 2
    # The name stays. The record follows the launch.
    assert Workspace(Path("repo")).pod() == {
        "name": "tool",
        "project": str(tmp_path / "repo"),
        "mode": "devcontainer",
        "root": str(tmp_path),
        "writable_parent": False,
    }
    approved = (settings.load(Workspace(Path("repo"))) or {})["approved"]
    assert f"Devcontainer {plan.file}: workspace {tmp_path} read-only" in approved


@pytest.mark.usefixtures("storage")
def test_isolated_github_startup(tmp_path: Path, host_config: Path):
    project = tmp_path / "repo"
    project.mkdir()
    host_config.write_text('gh-auth = ["readonly"]')
    with (
        patch.object(cli, "podman", return_value="true"),
        patch.object(cli, "workspace_image"),
        patch.object(cli, "launch", return_value=0) as launch,
        patch("t3_pod.github.keyring", return_value="readonly\n") as keyring,
        patch("builtins.input", return_value="y") as ask,
    ):
        args = ["shell", "--project", str(project), "--isolated"]
        assert cli.main(args) == 0
        prepared = launch.call_args.args[1]
        assert prepared.profile is None and prepared.profiles == ["readonly"]
        assert ask.call_count == 1  # Launch approval only.
        keyring.reset_mock()
        assert cli.main([*args, "--yes", "--no-gh-auth"]) == 0
        assert launch.call_args.args[1].profiles == []
        assert cli.main([*args, "--yes", "--allow", "example.org"]) == 0
        assert launch.call_args.args[1].profiles == []
        keyring.assert_not_called()


def test_approval_order(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    space = workspace(tmp_path)
    options = LaunchOptions(forward=["8000:8000", "9000:9000"])
    mounts = ["Devcontainer mount /a (read-only)", "Devcontainer mount /b (read/write)"]
    settings.save(space, options, access(options, mounts))
    options.forward.reverse()
    with patch("builtins.input", return_value="n") as ask:
        assert confirm(space, options, access(options, mounts), False, lambda: None)
        ask.assert_not_called()
        assert not confirm(
            space, options, access(options, mounts[::-1]), False, lambda: None
        )
        ask.assert_called_once()
    assert "order changed" in capsys.readouterr().out


def test_first_launch_summary(
    tmp_path: Path, home: Path, capsys: pytest.CaptureFixture[str]
):
    space = workspace(tmp_path)
    space.project = home / "code"
    space.devcontainer = None
    profile = home / ".config/terminal-config"
    profile.mkdir(parents=True)
    (profile / ".env").write_text("SECRET=hidden")
    with (
        patch.object(cli, "workspace_image"),
        patch("builtins.input", return_value="y"),
    ):
        assert cli.prepare(space, flags(no_gh_auth=True), False)
        assert capsys.readouterr().out == (
            "\n\nt3-pod: Start workspace\n\n"
            "  Dedicated container in ~/code (pod code)\n"
            "  HTTPS destinations: Fully open: any public host on port 443\n"
            "  Agent settings: Shared with host (~/.config/terminal-config)\n"
            "  Agents can read and change files in that terminal-config folder.\n\n"
            "  Note: Agents can read all values in ~/.config/terminal-config/.env.\n\n"
            "Start and remember these settings? [y/N] "
        )
        assert cli.prepare(space, flags(show_access=True), False)
        out = capsys.readouterr().out
        assert "root with six capabilities" in out and "shared credentials" in out
        assert "Git metadata" in out and "that terminal-config folder" in out
        approved = (settings.load(space) or {})["approved"]
        assert f"Writable terminal-config folder {profile}" in approved
        assert "hidden" not in out
        assert cli.prepare(space, flags(allow=["example.org"], no_env_file=True), False)
        out = capsys.readouterr().out
        assert "HTTPS destinations: example.org" in out and "Note:" not in out


@pytest.mark.parametrize("replaced", [None, "/user-terminal-config"])
def test_devcontainer_summary(
    tmp_path: Path,
    home: Path,
    capsys: pytest.CaptureFixture[str],
    replaced: str | None,
):
    space = workspace(tmp_path)
    space.project = home / "code"
    plan = MagicMock(workspace=(space.project, "/w", True), binds=[], replaced=replaced)
    plan.file = space.project / ".devcontainer/devcontainer.json"
    with (
        patch.object(cli, "workspace_image"),
        patch.object(cli.devcontainer, "config_file", return_value=plan.file),
        patch.object(cli.devcontainer, "plan", return_value=plan),
        patch("builtins.input", return_value="y"),
    ):
        assert cli.prepare(space, flags(devcontainer=True, no_gh_auth=True), False)
    shown = "that terminal-config folder" in capsys.readouterr().out
    approved = str((settings.load(space) or {})["approved"])
    assert shown == ("Writable terminal-config" in approved) == bool(replaced)


def test_summary_escapes_paths(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    space = workspace(tmp_path)
    space.project = tmp_path
    space.devcontainer = None
    path = tmp_path / "café\033[2J\r.env"
    with (
        patch.object(cli, "workspace_image"),
        patch.object(runtime, "profile_path", return_value=path),
    ):
        assert cli.prepare(space, flags(env_file=path, no_gh_auth=True), True)
        assert f"Environment file {path}" in (settings.load(space) or {})["approved"]
        assert cli.prepare(space, flags(isolated=True, no_gh_auth=True), True)
    out = capsys.readouterr().out
    assert "\033" not in out and "\r" not in out
    assert out.count(r"café\x1b[2J\r.env") == 5


@pytest.mark.parametrize(
    "bad",
    [
        "nas",
        "nas.ts.net",
        "nas.example.org",
        "192.0.2.1",
        "*.example-tailnet.ts.net",
        "https://nas.example-tailnet.ts.net",
        "näs.example-tailnet.ts.net",
    ],
)
def test_tailnet_name(bad: str):
    with pytest.raises(ValueError, match="full Tailscale name"):
        settings.normalize(LaunchOptions(tailnet=[bad]))


@pytest.mark.parametrize("port", ["", "0", "22", "23", "0443", "65536", "80:443", "*"])
def test_tailnet_port(port: str):
    with pytest.raises(ValueError, match="Invalid Tailscale port"):
        settings.normalize(
            LaunchOptions(tailnet=[f"nas.example-tailnet.ts.net:{port}"])
        )


def test_tailnet_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    project = tmp_path / "repo"
    project.mkdir()
    host = "nas.example-tailnet.ts.net"
    other = host + ":8444"
    args = ["shell", "--project", str(project)]
    with (
        patch.object(cli, "podman", return_value="true"),
        patch.object(cli, "workspace_image"),
        patch.object(cli, "launch", return_value=0) as launch,
        patch("builtins.input", return_value="y") as ask,
    ):
        assert (
            cli.main(
                [
                    *args,
                    "--tailnet",
                    host.upper(),
                    "--tailnet",
                    other,
                    "--tailnet",
                    host + ":443",
                ]
            )
            == 0
        )
        assert f"Tailnet to {host}:443" in capsys.readouterr().out
        assert cli.main(args) == 0
        assert launch.call_args.args[1].options.tailnet == [host + ":443", other]
        assert ask.call_count == 1
        assert cli.main([*args, "--tailnet", host]) == 0
        assert f"Removed: Tailnet to {other}" in capsys.readouterr().out
        assert cli.main([*args, "--dedicated"]) == 0
        assert not launch.call_args.args[1].options.tailnet
        assert ask.call_count == 3
        with pytest.raises(SystemExit):
            cli.main(["status", "--tailnet", host])
