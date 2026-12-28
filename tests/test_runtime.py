import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from t3_pod import cli, hardening
from t3_pod.cli import parse_allowed
from t3_pod.runtime import (
    ROOT,
    STATE,
    check_project,
    profile_mounts,
    profile_path,
    provider_mounts,
    validate,
)


def config() -> dict[str, Any]:
    return {
        "Id": "c" * 64,
        "Image": "pinned",
        "Config": {"User": "1000:1000"},
        "EffectiveCaps": None,
        "BoundingCaps": None,
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "PidMode": "private",
            "IpcMode": "private",
            "Privileged": False,
            "Devices": [],
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges", "label=disable"],
            "UsernsMode": "private",
            "IDMappings": {"UidMap": ["0:1:1000", "1000:0:1"], "GidMap": ["1000:0:1"]},
            "Tmpfs": {"/root": "rw"},
        },
        "Mounts": [
            {
                "Destination": "/workspaces/repo",
                "Type": "bind",
                "Source": "/repo",
                "RW": True,
            },
            {
                "Destination": "/egress",
                "Type": "bind",
                "Source": "/bridge",
                "RW": False,
            },
            {
                "Destination": "/root/.t3",
                "Type": "volume",
                "Name": "threads",
                "RW": True,
            },
            {"Destination": "/t3pod", "Type": "image", "Source": "pinned", "RW": False},
        ],
    }


def inspect_container(info: dict[str, Any]) -> None:
    validate(info, Path("/repo"), Path("/bridge"), "threads", "pinned")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("NetworkMode", "host"),
        ("Privileged", True),
        ("SecurityOpt", []),
        ("PidMode", "host"),
        ("IpcMode", "host"),
        ("CapAdd", ["CAP_SYS_ADMIN"]),
        ("Devices", ["device"]),
        ("ReadonlyRootfs", False),
    ],
)
def test_inspection(key: str, value: object):
    info = config()
    inspect_container(info)
    info["HostConfig"][key] = value
    with pytest.raises(ValueError):
        inspect_container(info)


def test_reject_root():
    info = config()
    info["Config"]["User"] = "0:0"
    with pytest.raises(ValueError):
        inspect_container(info)


def test_default_profile():
    """Root in the default mapping, a writable root and exactly six capabilities."""
    info = config()
    caps = ["CAP_" + c for c in hardening.CAPS]
    info["Config"]["User"] = "0:0"
    info["EffectiveCaps"] = info["BoundingCaps"] = caps
    info["HostConfig"].update(
        ReadonlyRootfs=False, UsernsMode="", IDMappings=None, Tmpfs={}
    )
    validate(info, Path("/repo"), Path("/bridge"), "threads", "pinned", strict=False)
    with pytest.raises(ValueError):
        inspect_container(info)
    for key, value in (
        ("BoundingCaps", [*caps, "CAP_SYS_ADMIN"]),
        ("EffectiveCaps", caps[1:]),
        ("ReadonlyRootfs", True),
        ("CapAdd", ["CAP_NET_RAW"]),
    ):
        changed = json.loads(json.dumps(info))
        (changed if key.endswith("Caps") else changed["HostConfig"])[key] = value
        with pytest.raises(ValueError):
            validate(
                changed,
                Path("/repo"),
                Path("/bridge"),
                "threads",
                "pinned",
                strict=False,
            )


@pytest.mark.parametrize("strict", [True, False])
def test_loopback_bypasses_proxy(strict: bool):
    """T3's MCP server on loopback must not go through the broker, which
    refuses it with 403."""
    args = hardening.run_args(strict)
    for name in ("NO_PROXY", "no_proxy"):
        assert f"{name}=127.0.0.1,localhost,::1" in args


def test_seccomp_option_is_exact():
    """Dedicated launches need the derived profile; devcontainers refuse one."""
    info = config()
    path = Path("/state/seccomp.json")
    options = info["HostConfig"]["SecurityOpt"]
    assert not hardening.check(info, True, {"/root"}, path)
    for value, dedicated in (
        (f"seccomp={path}", True),
        ("seccomp=unconfined", False),
        ("seccomp=/state/other.json", False),
    ):
        info["HostConfig"]["SecurityOpt"] = [*options, value]
        assert hardening.check(info, True, {"/root"}, path) is dedicated
        assert not hardening.check(info, True, {"/root"})


def test_seccomp_profile_only_adds_chroot(tmp_path: Path):
    """As in containers-common: chroot depends on CAP_SYS_CHROOT."""
    source = tmp_path / "seccomp.json"
    caps = {"caps": ["CAP_SYS_CHROOT"]}
    general: dict[str, Any] = {"names": ["read", "mount"], "action": "SCMP_ACT_ALLOW"}
    bpf: dict[str, Any] = {
        "names": ["bpf"],
        "action": "SCMP_ACT_ERRNO",
        "excludes": {"caps": ["CAP_SYS_ADMIN"]},
    }
    profile: dict[str, Any] = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "archMap": [{"architecture": "SCMP_ARCH_X86_64"}],
        "syscalls": [
            general,
            {"names": ["chroot"], "action": "SCMP_ACT_ALLOW", "includes": caps},
            {"names": ["chroot"], "action": "SCMP_ACT_ERRNO", "excludes": caps},
            bpf,
        ],
    }
    source.write_text(json.dumps(profile))
    with patch("subprocess.check_output", return_value=f"{source}\n"):
        derived = json.loads(hardening.seccomp_profile())
    allow = {"names": ["chroot"], "action": "SCMP_ACT_ALLOW"}
    assert derived == profile | {"syscalls": [general, bpf, allow]}
    with (
        patch("subprocess.check_output", return_value="\n"),
        pytest.raises(ValueError, match="no seccomp profile"),
    ):
        hardening.seccomp_profile()


@pytest.mark.parametrize("uid", [0, 1000])
def test_browser_wrapper(tmp_path: Path, uid: int):
    """Chrome gets uid 1000, a folder it can reach and Playwright's pipes."""
    chrome = tmp_path / "chrome"
    chrome.write_text('#!/bin/sh\necho "HOME=$HOME"\nprintf "%s\\n" "$@"\ncat <&3\n')
    log = tmp_path / "log"
    for name, body in {
        "id": f"echo {uid}",
        "chown": f'echo "chown $*" >> {log}',
        "setpriv": f'echo "setpriv $*" >> {log}; shift 5; exec "$@"',
    }.items():
        (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n")
    for name in ("id", "chown", "setpriv", "chrome"):
        (tmp_path / name).chmod(0o755)
    script = (ROOT / "t3_pod/image/t3-browser").read_text()
    home, moved = tmp_path / "root", tmp_path / "var"
    for old, new in (
        ("/opt/chrome-headless-shell/chrome-headless-shell", chrome),
        ("/root/", f"{home}/"),
        ("/var/lib/t3-browser", moved),
        ("-user 0", f"-user {os.getuid()}"),
    ):
        assert old in script
        script = script.replace(old, str(new))

    wrapper = tmp_path / "t3-browser"
    wrapper.write_text(script)
    temporary = tmp_path / "tmp"
    temporary.mkdir()

    def run(data: Path) -> list[str]:
        command = ["bash", "-c", 'exec sh "$@" 3<<<piped', "bash", str(wrapper)]
        return subprocess.check_output(
            [*command, f"--user-data-dir={data}", "about:blank"],
            env={
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "HOME": "/old",
                "TMPDIR": str(temporary),
            },
            text=True,
        ).splitlines()

    profile = home / "profiles/default"
    profile.mkdir(parents=True)
    proxy = "--proxy-server=http://127.0.0.1:8181"
    stock = [proxy, f"--user-data-dir={profile}", "about:blank"]
    if uid:
        assert run(profile) == ["HOME=/old", *stock, "piped"]
        assert not log.exists() and not moved.exists()
        return
    data = moved / "default"
    expected = [f"HOME={data}", *stock, f"--user-data-dir={data}", "piped"]
    assert run(profile) == expected
    assert log.read_text().splitlines()[0] == f"chown 1000:1000 {data}"
    assert "setpriv --reuid 1000 --regid 1000 --clear-groups" in log.read_text()
    # The profile is kept until T3 clears its own folder.
    (data / "cookies").touch()
    run(profile)
    assert (data / "cookies").exists()
    (profile / ".t3-pod").unlink()
    run(profile)
    assert not (data / "cookies").exists()
    # Chrome can write to Playwright's download folders, and no others.
    assert "chown -h" not in log.read_text()
    downloads = temporary / "playwright-artifacts-x"
    downloads.mkdir(mode=0o700)
    (temporary / "other").mkdir()
    assert run(profile) == expected
    handed = [s for s in log.read_text().splitlines() if s.startswith("chown -h")]
    assert handed == [f"chown -h 1000:1000 {downloads}"]
    # A temporary profile stays where T3 removes it.
    private = tmp_path / "t3-html-preview"
    private.mkdir(mode=0o700)
    assert f"--user-data-dir={private}/profile" in run(private / "profile")[-2]
    assert (private / "profile").is_dir()
    assert stat.S_IMODE(private.stat().st_mode) == 0o701


def test_mounts():
    for key, value in (("RW", True), ("Source", "/other")):
        info = config()
        info["Mounts"][1][key] = value
        with pytest.raises(ValueError):
            inspect_container(info)
    info = config()
    info["Mounts"].append(info["Mounts"][0])
    with pytest.raises(ValueError):
        inspect_container(info)


def test_project(tmp_path: Path):
    check_project(tmp_path)
    for path in (ROOT, ROOT.parent, Path.home(), STATE, Path("/")):
        with pytest.raises(ValueError):
            check_project(path)


def test_allowlist():
    assert parse_allowed(None) is None
    assert parse_allowed(["GitHub.COM", "*.example.org"]) == {
        "github.com",
        "*.example.org",
    }
    for rule in ("*", "localhost", "https://example.org", "a.lan", "10.0.0.1"):
        with pytest.raises(ValueError):
            parse_allowed([rule])


def test_installed_image():
    image = ROOT / "t3_pod" / "image"
    for name in (
        "Containerfile",
        "install-tools",
        "provider_auth.py",
        "gh-auth",
        "gh-auth.md",
        "t3-pod.md",
        "verify-sandbox",
        "start",
        "t3-browser",
        "policy.json",
        "SKILL.md",
    ):
        assert (image / name).is_file()
    policy = json.loads((image / "policy.json").read_text())
    assert policy["limits"]["linkedEnvironments"] is False
    assert set(policy["limits"]["providers"]["allowedDrivers"]) == {
        "codex",
        "claudeAgent",
    }
    browser = policy["settings"]["enableAgentBrowserAccess"]
    assert browser == {"value": False, "locked": True}


def test_profile_selection(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    with (
        patch.object(Path, "home", return_value=tmp_path),
        patch.object(cli, "podman", return_value="true"),
        patch.object(cli, "Workspace") as workspace,
        patch.object(cli, "workspace_image"),
        patch.object(cli, "launch", return_value=0) as launch,
    ):
        workspace.return_value.state = tmp_path
        workspace.return_value.devcontainer = None
        workspace.return_value.running.return_value = False

        def run(*args: str):
            assert (
                cli.main(
                    ["shell", "--project", str(project), "-y", "--dedicated", *args]
                )
                == 0
            )
            prepared = launch.call_args.args[1]
            return prepared.profile, prepared.env_file

        default = tmp_path / ".config/terminal-config"
        assert run() == (default, None)
        assert not default.exists()
        default.mkdir(parents=True)
        env = default / ".env"
        env.write_text("EXAMPLE=fixture")
        assert run() == (default, env)
        assert run("--no-env-file") == (default, None)
        assert run("--isolated") == (None, None)
        assert run("--config-profile", "work") == (
            tmp_path / ".config/t3-pod/profiles/work",
            None,
        )
        named = tmp_path / ".config/t3-pod/profiles/work"
        named.mkdir(parents=True)
        (named / ".env").write_text("EXAMPLE=named")
        assert run("--config-profile", "work") == (named, named / ".env")
        assert run("--config-profile", "work", "--no-env-file") == (named, None)
        override = tmp_path / ".env"
        override.write_text("EXAMPLE=override")
        assert run("--env-file", str(override)) == (default, override)
        assert run("--isolated", "--env-file", str(override)) == (None, override)
        assert run("--config-profile", "work", "--env-file", str(override)) == (
            named,
            override,
        )


def test_provider_mounts(tmp_path: Path):
    profile = tmp_path / "profile"
    project = tmp_path / "project"
    assert provider_mounts(None, project) == []
    mounts = provider_mounts(profile, project)
    assert {dest for _, dest, _ in mounts} == {
        "/root/.codex",
        "/root/.claude",
        "/root/.claude.json",
    }
    assert not (profile / ".env").exists()
    env = profile / ".env"
    env.write_text("FIXTURE=1")
    mounts = provider_mounts(profile, project, env)
    assert (env, "/user-terminal-config/.env", False) in mounts
    info = config()
    for src, dest, rw in mounts:
        info["Mounts"].append(
            {"Destination": dest, "Source": str(src), "Type": "bind", "RW": rw}
        )
    validate(info, Path("/repo"), Path("/bridge"), "threads", "pinned", mounts)
    info["Mounts"][4]["RW"] = True
    with pytest.raises(ValueError):
        validate(info, Path("/repo"), Path("/bridge"), "threads", "pinned", mounts)
    with pytest.raises(ValueError):
        provider_mounts(profile, tmp_path)
    with pytest.raises(ValueError):
        profile_path("../other")
    (profile / ".codex").rmdir()
    (profile / ".codex").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        provider_mounts(profile, project)


def test_profile_mounts(tmp_path: Path):
    profile = tmp_path / "profile"
    project = tmp_path / "project"
    # In /root, so that the preview browser cannot reach it.
    target = "/root/.user-terminal-config"

    def mounts(env_file: Path | None = None, folder: Path | None = profile):
        found = profile_mounts(folder, project, env_file)
        return [m for m in found if not m[1].startswith("/root/.c")]

    other = tmp_path / "other.env"
    other.touch()
    assert mounts(folder=None) == []
    assert mounts(other, None) == [(other, target + "/.env", False)]
    # Nothing is created for missing shell settings or .env.
    assert mounts() == [(profile, target, True)]
    assert mounts(other) == [(profile, target, True), (other, "/root/.env", False)]
    assert {p.name for p in profile.iterdir()} == {".codex", ".claude", ".claude.json"}
    for name in ("zshrc", "bashrc", "forge_auth"):
        (profile / name).touch()
    shell = [
        (profile, target, True),
        (profile / "bashrc", target + "/bashrc", False),
        (profile / "zshrc", target + "/zshrc", False),
    ]
    assert mounts() == shell
    env = profile / ".env"
    env.touch()
    assert mounts(env) == [*shell, (env, target + "/.env", False)]
    assert mounts(other) == [*shell, (other, target + "/.env", False)]
    # Another file in the folder is read-only at its own path too.
    work = profile / "work.env"
    work.touch()
    own = (work, target + "/work.env", False)
    assert mounts(work) == [*shell, (work, target + "/.env", False), own]
    env.unlink()
    assert mounts(work) == [*shell, (work, "/root/.env", False), own]
    env.touch()
    # --no-env-file hides it.
    assert mounts() == [*shell, (Path("/dev/null"), target + "/.env", False)]
    (profile / "inputrc").symlink_to(env)
    with pytest.raises(ValueError, match="symlink"):
        mounts()


def test_concurrent_profile_creation(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor

    profile = tmp_path / "shared"

    def initialize(i: int):
        return provider_mounts(profile, tmp_path / str(i))

    with ThreadPoolExecutor(4) as pool:
        mounts = list(pool.map(initialize, range(8)))
    assert all(m == mounts[0] for m in mounts)
    settings = profile / ".claude.json"
    assert json.loads(settings.read_text()) == {}
    settings.unlink()
    settings.symlink_to(tmp_path / "external")
    with pytest.raises(ValueError, match="symlink"):
        provider_mounts(profile, tmp_path / "project")


def test_profile_path_resolves_linked_config(tmp_path: Path):
    (tmp_path / "network/.config/terminal-config").mkdir(parents=True)
    (tmp_path / "home").mkdir()
    (tmp_path / "home/.config").symlink_to(tmp_path / "network/.config")
    with patch.object(Path, "home", return_value=tmp_path / "home"):
        profile = profile_path(None)
    assert profile == tmp_path / "network/.config/terminal-config"
    (profile / ".env").write_text("EXAMPLE=fixture")
    provider_mounts(profile, tmp_path / "project", profile / ".env")


def test_profile_path_resolves_linked_profile(tmp_path: Path):
    (tmp_path / "scratch/terminal-config").mkdir(parents=True)
    (tmp_path / "home/.config/t3-pod/profiles").mkdir(parents=True)
    (tmp_path / "home/.config/terminal-config").symlink_to(
        tmp_path / "scratch/terminal-config"
    )
    (tmp_path / "scratch/work").mkdir()
    (tmp_path / "home/.config/t3-pod/profiles/work").symlink_to(
        tmp_path / "scratch/work"
    )
    with patch.object(Path, "home", return_value=tmp_path / "home"):
        profile = profile_path(None)
        assert profile_path("work") == tmp_path / "scratch/work"
    assert profile == tmp_path / "scratch/terminal-config"
    provider_mounts(profile, tmp_path / "project")
    (profile / ".claude").rmdir()
    (profile / ".claude").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="symlink"):
        provider_mounts(profile, tmp_path / "project")


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from t3_pod import runtime

    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    (tmp_path / "work/project").mkdir(parents=True)
    workspace = runtime.Workspace(tmp_path / "work/project")
    workspace.git = {}
    return workspace


def test_container_reused_until_launch_changes(
    workspace: Any, capsys: pytest.CaptureFixture[str]
):
    from t3_pod import runtime

    launch = {"workspace": "dedicated", "mounts": [["/a", "/mnt/a", False]]}
    calls: list[tuple[object, ...]] = []

    def record(*args: object) -> None:
        calls.append(args)

    exists = subprocess.CompletedProcess[str]([], 0)
    with (
        patch.object(runtime, "podman", side_effect=record),
        patch.object(subprocess, "run", return_value=exists),
    ):
        assert not workspace.reuse(launch)
        assert workspace.reuse(launch)
        assert calls[-1] == ("stop", "-t", "5", workspace.name)
        assert not workspace.reuse(launch | {"mounts": []})
        assert "Recreating the container: mounts changed" in capsys.readouterr().out
        assert calls[-1][:2] == ("rm", "--ignore")
        workspace.strict = True
        assert not workspace.reuse(launch | {"mounts": []})
        workspace.finish(True)
        assert calls[-1][:2] == ("rm", "--ignore")
        workspace.strict = False
        assert not workspace.reuse(launch)
        workspace.finish(True)
        assert calls[-1] == ("stop", "--ignore", "-t", "5", workspace.name)
        assert (workspace.state / "launch.json").exists()
        # A launch that never got T3 running is not kept or reused.
        workspace.finish(False)
        assert calls[-1][:2] == ("rm", "--ignore")
        assert not (workspace.state / "launch.json").exists()
        assert not workspace.reuse(launch)
        workspace.reset()
        assert calls[-1][:2] == ("rm", "--ignore")
    assert not (workspace.state / "launch.json").exists()


def test_unanswered_exists_keeps_the_launch_record(workspace: Any):
    from t3_pod import runtime

    record = workspace.state / "launch.json"
    record.write_text('{"saved": true}')
    result = subprocess.CompletedProcess[str]([], 125)
    with (
        patch.object(subprocess, "run", return_value=result),
        patch.object(runtime, "podman") as podman,
    ):
        with pytest.raises(subprocess.CalledProcessError):
            workspace.reuse({"workspace": "dedicated"})
        assert record.read_text() == '{"saved": true}'
        result.returncode = 1
        assert not workspace.reuse({"workspace": "dedicated"})
        podman.assert_not_called()
    assert "saved" not in json.loads(record.read_text())


@pytest.mark.parametrize("strict", [False, True])
def test_failed_stop_after_a_session_forgets_it(workspace: Any, strict: bool):
    from t3_pod import runtime

    workspace.strict = strict
    workspace.record.write_text("c" * 64)
    error = subprocess.CalledProcessError(125, "podman")
    with (
        patch.object(runtime, "podman", side_effect=error),
        pytest.raises(subprocess.CalledProcessError),
    ):
        workspace.finish(True)
    assert not workspace.record.exists()


def test_reset_refused_while_session_runs(workspace: Any):
    import fcntl

    with (workspace.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="Session running"):
            workspace.reset()


def test_apt_setup_rewrites_archive_sources(tmp_path: Path):
    lists = tmp_path / "sources.list.d"
    (tmp_path / "apt.conf.d").mkdir()
    lists.mkdir()
    (lists / "ubuntu.sources").write_text(
        "URIs: http://archive.ubuntu.com/ubuntu/\n"
        "URIs: http://security.ubuntu.com/ubuntu/\n"
        "URIs: http://example.org/ubuntu/\n"
    )
    (tmp_path / "sources.list").write_text(
        "deb http://ppa.launchpadcontent.net/x/y/ubuntu resolute main\n"
    )
    script = hardening.APT_SETUP.replace("/etc/apt", str(tmp_path))
    subprocess.run(["sh", "-c", script], check=True)
    assert (lists / "ubuntu.sources").read_text() == (
        "URIs: https://archive.ubuntu.com/ubuntu/\n"
        "URIs: https://security.ubuntu.com/ubuntu/\n"
        "URIs: http://example.org/ubuntu/\n"
    )
    assert "https://ppa." in (tmp_path / "sources.list").read_text()
    conf = (tmp_path / "apt.conf.d/99t3-pod").read_text()
    assert conf == 'Acquire::https::Proxy "http://127.0.0.1:8181/";\n'


def test_git_identity_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from t3_pod import runtime

    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".gitconfig").write_text(
        "[user]\n\tname = Ada Lovelace\n[credential]\n\thelper = store\n"
    )
    (tmp_path / "work/project").mkdir(parents=True)
    workspace = runtime.Workspace(tmp_path / "work/project")
    assert workspace.git == {
        "GIT_AUTHOR_NAME": "Ada Lovelace",
        "GIT_COMMITTER_NAME": "Ada Lovelace",
    }


def test_kept_container(workspace: Any):
    from t3_pod import runtime

    record = workspace.state / "launch.json"
    exists = subprocess.CompletedProcess[str]([], 0)
    with patch.object(runtime.subprocess, "run", return_value=exists):
        assert not workspace.kept()
        record.write_text(json.dumps({"profile": True}))
        assert not workspace.kept()
        record.write_text(json.dumps({"profile": False}))
        assert workspace.kept()


def test_signals_exit_like_the_shell(monkeypatch: pytest.MonkeyPatch):
    import signal

    from t3_pod import cli

    def ignore(*_: object) -> None:
        pass

    monkeypatch.setattr(signal, "signal", ignore)
    with pytest.raises(SystemExit):
        cli.stop(signal.SIGHUP, None)


def test_dedicated_container_reuse_and_failure(
    workspace: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from t3_pod import runtime

    cid = "c" * 64
    info = config()
    info["Mounts"][0]["Source"] = str(workspace.project)
    info["Mounts"][0]["Destination"] = workspace.folder
    info["Mounts"][1]["Source"] = str(tmp_path)
    info["Mounts"][2]["Name"] = workspace.volume
    seccomp = workspace.state / "seccomp.json"
    info["HostConfig"]["SecurityOpt"].append(f"seccomp={seccomp}")
    monkeypatch.setattr(hardening, "seccomp_profile", lambda: "{}")
    calls: list[tuple[object, ...]] = []

    def podman(*args: object) -> str:
        calls.append(args)
        return json.dumps([info]) if args[-2:] == ("inspect", cid) else cid

    monkeypatch.setattr(runtime, "podman", podman)
    monkeypatch.setattr(runtime, "workspace_image", lambda: "pinned")

    def no_mounts(*_: object) -> list[runtime.Mount]:
        return []

    monkeypatch.setattr(runtime, "extra_mounts", no_mounts)
    monkeypatch.setattr(runtime, "provider_mounts", no_mounts)
    # The default profile: a kept container is inspected, validated, started.
    caps = ["CAP_" + c for c in hardening.CAPS]
    info["Config"]["User"] = "0:0"
    info["EffectiveCaps"] = info["BoundingCaps"] = caps
    info["HostConfig"].update(
        ReadonlyRootfs=False, UsernsMode="", IDMappings=None, Tmpfs={}
    )
    with (
        patch.object(workspace, "reuse", return_value=True) as reuse,
        patch.object(hardening, "apt") as apt,
        patch.object(hardening, "ready", return_value=True),
        workspace.container(tmp_path, None, None, ()) as running,
    ):
        assert running == cid
    assert not any(c[0] == "create" for c in calls)
    assert ("start", cid) in calls
    assert calls[-1] == ("stop", "--ignore", "-t", "5", workspace.name)
    apt.assert_called_once_with(cid)
    # A new container that never starts T3 is removed, not kept.
    calls.clear()
    with (
        patch.object(workspace, "reuse", return_value=False),
        patch.object(hardening, "apt"),
        patch.object(hardening, "ready", return_value=False),
        pytest.raises(ValueError, match="T3 did not start"),
        workspace.container(tmp_path, None, None, ()),
    ):
        pass
    assert calls[0][0] == "create" and calls[-1][:2] == ("rm", "--ignore")
    assert f"--security-opt=seccomp={seccomp}" in calls[0]
    assert f"T3_POD_PROJECT={workspace.project}" in calls[0]
    assert f"T3_POD_NAME={workspace.name}" in calls[0]  # Not named yet.
    assert seccomp.read_text() == "{}"
    # A container kept with other rules or another name is recreated.
    assert "seccomp profile" in reuse.call_args.args[0]
    assert reuse.call_args.args[0]["pod name"] == workspace.name


@pytest.mark.parametrize(
    "fault, strict, reused, kept",
    [
        ("inspect", False, True, True),
        ("start", False, True, True),
        ("ready", False, True, True),
        ("unsafe", False, True, False),
        ("start", False, False, False),
        ("ready", False, False, False),
        ("start", True, False, False),
    ],
)
@pytest.mark.parametrize("podman_down", [False, True])
def test_failed_launch_keeps_only_a_container_that_worked(
    workspace: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
    strict: bool,
    reused: bool,
    kept: bool,
    podman_down: bool,
):
    from t3_pod import runtime

    cid = "c" * 64
    workspace.strict = strict
    record = workspace.state / "launch.json"
    record.write_text("{}")
    calls: list[str] = []

    def podman(*args: str) -> str:
        calls.append(args[0])
        if args[-2:] == ("inspect", cid):
            if fault == "inspect":
                raise ValueError("inspect failed")
            return "[{}]"
        if args[0] == "start" and fault == "start":
            raise ValueError("start failed")
        if args[0] in ("stop", "rm") and podman_down:
            raise subprocess.CalledProcessError(125, "podman")
        return cid

    def validate(*_: object) -> None:
        if fault == "unsafe":
            raise ValueError("unsafe failed")

    monkeypatch.setattr(runtime, "podman", podman)
    monkeypatch.setattr(runtime, "validate", validate)
    monkeypatch.setattr(runtime, "workspace_image", lambda: "pinned")
    with (
        patch.object(workspace, "reuse", return_value=reused),
        patch.object(hardening, "seccomp_profile", return_value="{}"),
        patch.object(hardening, "apt"),
        patch.object(hardening, "ready", return_value=False),
        # The launch's own error, even if Podman cannot stop the container.
        pytest.raises(ValueError, match="did not start|failed"),
        workspace.container(tmp_path, None, None, ()),
    ):
        pass
    assert calls[-1] == ("stop" if kept else "rm")
    assert ("start" in calls) == (fault in ("start", "ready"))
    # The record is what lets the next launch reuse the container.
    assert record.exists() == kept
    assert not workspace.record.exists()
    shown = capsys.readouterr().err
    assert ("t3-pod reset" in shown) == kept
    assert ("may still be running" in shown) == podman_down


def test_pod_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from t3_pod import runtime

    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")

    def pod(path: str) -> runtime.Workspace:
        (tmp_path / path).mkdir(parents=True, exist_ok=True)
        return runtime.Workspace(tmp_path / path)

    first = pod("a/My_Project.v2")
    assert first.pod() is None and first.pod_name == first.name
    assert first.named(mode="dedicated", root=str(first.project)) == "my-project-v2"
    # A clash takes a suffix. Names never move once given.
    second = pod("b/my-project-v2")
    assert second.named() == "my-project-v2-2"
    assert pod("c/my-project-v2").named() == "my-project-v2-3"
    assert second.named(mode="devcontainer") == "my-project-v2-2"
    assert second.pod() == {
        "name": "my-project-v2-2",
        "project": str(second.project),
        "mode": "devcontainer",
    }
    assert pod("d/...").named() == "pod"
    # --name must be a free, safe label.
    for bad in ("Caps", "a_b", "-a", "a" * 41, "my-project-v2"):
        with pytest.raises(ValueError, match="pod name|taken"):
            second.named(bad)
    assert second.named("tools") == "tools"
    assert runtime.pod_project("tools") == second.project
    with pytest.raises(ValueError, match="Known pods: my-project-v2, my-project-v2-3"):
        runtime.pod_project("nope")
    # A pod launched before names existed gets one when next used.
    (tmp_path / "e/old").mkdir(parents=True)
    old = runtime.STATE / runtime.Workspace(tmp_path / "e/old").state.name
    (old / "options.json").write_text("{}")
    assert runtime.Workspace(tmp_path / "e/old", create=False).pod_name == "old"


def test_neighbours_mount_the_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import fcntl

    from t3_pod import runtime

    monkeypatch.setattr(runtime, "STATE", tmp_path / "state")
    (tmp_path / "work/tool").mkdir(parents=True)
    parent = runtime.Workspace(tmp_path / "work")
    parent.named(mode="dedicated", root=str(parent.project))
    child = runtime.Workspace(tmp_path / "work/tool")
    child.named(mode="devcontainer", root=str(parent.project), writable_parent=True)
    assert parent.neighbours() == child.neighbours() == []  # None running.
    with (child.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert [p["name"] for p in parent.neighbours()] == ["tool"]
        assert child.neighbours() == []
    with (parent.state / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert [p["name"] for p in child.neighbours()] == ["work"]


@pytest.mark.parametrize("strict", [False, True])
def test_dedicated_tailnet_policy(workspace: Any, tmp_path: Path, strict: bool):
    from t3_pod import runtime

    info = config()
    workspace.strict = strict
    info["Mounts"][0].update(
        Source=str(workspace.project), Destination=workspace.folder
    )
    info["Mounts"][1]["Source"] = str(tmp_path)
    info["Mounts"][2]["Name"] = workspace.volume
    info["HostConfig"]["SecurityOpt"].append(
        f"seccomp={workspace.state / 'seccomp.json'}"
    )
    if not strict:
        info["Config"]["User"] = "0:0"
        info["EffectiveCaps"] = info["BoundingCaps"] = [
            "CAP_" + c for c in hardening.CAPS
        ]
        info["HostConfig"].update(
            ReadonlyRootfs=False, UsernsMode="", IDMappings=None, Tmpfs={}
        )
    policy = tmp_path / "linked-policy.json"
    target = "/etc/t3code/policy.json"
    workspace.tailnet = ["nas.example-tailnet.ts.net:443"]

    def podman(*args: str):
        return (
            json.dumps([info]) if args[-2:] == ("inspect", info["Id"]) else info["Id"]
        )

    with (
        patch.object(runtime, "podman", side_effect=podman),
        patch.object(runtime, "workspace_image", return_value="pinned"),
        patch.object(hardening, "seccomp_profile", return_value="{}"),
        patch.object(hardening, "apt"),
        patch.object(hardening, "ready", return_value=True),
        patch.object(workspace, "reuse", return_value=not strict) as reuse,
    ):
        with (
            pytest.raises(ValueError, match="Unexpected container mounts"),
            workspace.container(tmp_path, None, None, ()),
        ):
            pass
        info["Mounts"].append(
            {"Type": "bind", "Source": str(policy), "Destination": target, "RW": False}
        )
        with workspace.container(tmp_path, None, None, ()):
            limits = json.loads(policy.read_text())["limits"]
            assert limits["linkedEnvironments"] is True
            assert (
                limits["providers"]["instances"]["codex"]["binaryPath"]
                == "/opt/codex/bin/codex"
            )
            assert [str(policy), target, False] in reuse.call_args.args[0]["mounts"]
        workspace.tailnet = []
        with (
            pytest.raises(ValueError, match="Unexpected container mounts"),
            workspace.container(tmp_path, None, None, ()),
        ):
            pass
        assert reuse.call_args.args[0]["mounts"] == []


@pytest.mark.parametrize("signed_out", [True, False])
def test_reset_forgets_private_identity(
    workspace: Any, signed_out: bool, capsys: pytest.CaptureFixture[str]
):
    from t3_pod import runtime

    folder = workspace.state / "tailscale"
    folder.mkdir()
    state = folder / "tailscaled.state"
    state.touch()
    with pytest.raises(ValueError):
        provider_mounts(None, workspace.project, state)
    with pytest.raises(ValueError):
        provider_mounts(folder, workspace.project)

    def logout(_: Path):
        # The key is needed to sign out, so deletion must come after.
        assert state.exists()
        return signed_out

    with (
        patch.object(runtime, "podman"),
        patch.object(runtime.tailnet, "logout", side_effect=logout) as called,
    ):
        workspace.reset()
        called.assert_called_once_with(workspace.state)
        assert not folder.exists()
        # Nothing to sign out of the second time.
        workspace.reset()
        called.assert_called_once()
    assert ("could not sign out" in capsys.readouterr().err) != signed_out
