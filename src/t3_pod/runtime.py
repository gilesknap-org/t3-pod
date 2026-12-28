"""Create, inspect, then start a dedicated local Podman workspace."""

import contextlib
import fcntl
import functools
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__, hardening, relay, tailnet
from .control import Control, address
from .github import GitHub
from .gitlab import GitLab
from .proxy import Broker, Policy, destination

if TYPE_CHECKING:
    from .devcontainer import Plan
    from .settings import LaunchOptions

ROOT = Path(__file__).resolve().parent.parent
IMAGE_TAG = __version__.replace("+", "_")
IMAGE = "localhost/t3-pod:" + IMAGE_TAG
REGISTRY = "ghcr.io/diamondlightsource/t3-pod"
VERSION_LABEL = "org.opencontainers.image.version"
STATE = Path.home() / ".local/share/t3-pod"
TERMINAL_CONFIG = "/user-terminal-config"
# The dedicated image links TERMINAL_CONFIG here. T3's preview browser runs as
# uid 1000, which cannot enter /root whatever the host's file permissions.
DEDICATED_CONFIG = "/root/.user-terminal-config"
# From the host terminal-config: shell settings, never credentials.
SHELL_FILES = ("bashrc", "zshrc", "inputrc")


def podman(*args: str) -> str:
    return subprocess.check_output(["podman", *args], text=True).strip()


def workspace_image(reference: str | None = None) -> str:
    """Check the label and return the immutable ID from the same inspection.

    A missing image for a released version is pulled. Podman selects the host's
    architecture.
    """
    release = "+" not in __version__ and ".dev" not in __version__
    if reference is None and release:
        try:
            podman("image", "exists", IMAGE)
        except subprocess.CalledProcessError as error:
            if error.returncode == 1:  # Missing; other failures inspect below.
                return pull_image()
    reference = reference or IMAGE
    build = "Run t3-pod build (always needed for development versions)."
    try:
        info = json.loads(podman("image", "inspect", reference))[0]
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Cannot inspect {reference}. {build}") from error
    labels: dict[str, str] = info.get("Labels") or {}
    if labels.get(VERSION_LABEL) != __version__:
        raise ValueError(f"Expected workspace version {__version__}. {build}")
    return info["Id"]


def pull_image() -> str:
    reference = f"{REGISTRY}:{__version__}"
    print(f"Pulling the workspace image {reference}", flush=True)
    try:
        image = podman("pull", reference).splitlines()[-1]
    except subprocess.CalledProcessError as error:
        raise ValueError(
            f"Cannot pull {reference}. Check the network, or run t3-pod build."
        ) from error
    verified = workspace_image(image)
    podman("tag", verified, IMAGE)
    return verified


def check_project(project: Path) -> None:
    if not project.is_dir() or project == Path.home() or len(project.parts) < 3:
        raise ValueError("Select a dedicated project directory")
    if any(
        p.resolve().is_relative_to(project)
        for p in (ROOT, STATE, Path.home(), Path("/usr/bin/python3"))
    ):
        raise ValueError(
            "The writable project must exclude the launcher, home and state"
        )
    if project.is_relative_to(STATE.resolve()) or any(
        c in str(project) for c in ',\n"'
    ):
        raise ValueError("Unsupported project path")


def profile_path(name: str | None) -> Path:
    # Sites often link ~/.config or the profile itself to other storage. The
    # links live in the user's own config, which the agent cannot write.
    # Later checks still reject symlinks inside the profile.
    config = (Path.home() / ".config").resolve()
    if name is None:
        return (config / "terminal-config").resolve()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError("Use a short profile name without path separators")
    return (config / "t3-pod/profiles" / name).resolve()


def provider_sources(options: "LaunchOptions") -> tuple[Path | None, Path | None]:
    """The provider profile and environment file that a launch mounts."""
    profile = None if options.isolated else profile_path(options.config_profile)
    if options.env_file is not None:
        return profile, Path(options.env_file)
    if profile and not options.no_env_file and (profile / ".env").exists():
        return profile, profile / ".env"
    return profile, None


Mount = tuple[Path, str, bool]
# Shared read/write from the provider profile into the pod's home.
PROVIDER_FILES = (".codex", ".claude", ".claude.json")


def check_tree(path: Path) -> None:
    pending = [path]
    while pending:
        entry = pending.pop()
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            if entry != path and entry.is_mount():
                raise ValueError(f"Nested filesystem in mount: {str(entry)!r}")
            pending.extend(entry.iterdir())
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"Unsafe mount entry: {str(entry)!r}")


def container_storage() -> list[Path]:
    """Podman's storage and configuration, which no mount may overlap."""
    store = json.loads(podman("info", "--format", "{{json .Store}}"))
    run = Path(store["runRoot"])
    paths = [Path(store[key]) for key in ("graphRoot", "volumePath")]
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    if run.resolve() == Path(runtime).resolve():
        # Some hosts set runRoot to the whole runtime folder, which other
        # programs share. Protect only what Podman keeps there.
        driver = store["graphDriverName"]
        names = [driver, *(f"{driver}-{n}" for n in ("containers", "layers", "locks"))]
        names += ["containers", "crun", "libpod", "netns", "networks", "podman", "runc"]
        paths += [run / name for name in names]
    else:
        paths.append(run)
    return [*paths, Path.home() / ".config/containers"]


def extra_mounts(
    requests: tuple[tuple[Path, bool], ...],
    project: Path,
    profile: Path | None,
    env_file: Path | None,
) -> list[Mount]:
    if not requests:
        return []
    home = Path.home()
    launcher = ROOT.parent if (ROOT.parent / "t3-pod").is_file() else ROOT
    protected = [
        project,
        launcher,
        Path(sys.executable),
        Path(sys.argv[0]),
        STATE,
        profile_path(None),
        home / ".config/t3-pod",
        Path("/proc"),
        Path("/sys"),
        Path("/dev"),
        Path("/run"),
        Path("/usr/bin/python3"),
    ]
    protected.extend(p for p in (profile, env_file) if p is not None)
    protected.extend(container_storage())
    excluded = [p.resolve() for p in protected]
    mounts: list[Mount] = []
    names: set[str] = set()
    for path, writable in requests:
        source = path.expanduser().absolute()
        if (
            len(source.parts) < 3
            or not str(source).isprintable()
            or any(c in str(source) for c in ',"')
            or ".." in source.parts
            or any(p.is_symlink() for p in (source, *source.parents))
            or home.is_relative_to(source)
            or source.name in names
            or any(
                p.is_relative_to(source) or source.is_relative_to(p) for p in excluded
            )
        ):
            raise ValueError(f"Unsafe or overlapping mount: {str(source)!r}")
        check_tree(source)
        names.add(source.name)
        excluded.append(source)
        mounts.append((source, f"/mnt/{source.name}", writable))
    return mounts


def provider_mounts(
    profile: Path | None,
    project: Path,
    env_file: Path | None = None,
    home: str = "/root",
) -> list[Mount]:
    mounts: list[Mount] = []
    if env_file is not None:
        if (
            env_file.resolve() != env_file
            or env_file.is_relative_to(STATE.resolve())
            or not env_file.is_file()
            or env_file.stat().st_nlink != 1
            or any(c in str(env_file) for c in ',\n"')
        ):
            raise ValueError("Use a regular environment file without symlinks")
        mounts.append((env_file, f"{TERMINAL_CONFIG}/.env", False))
    if profile is None:
        return mounts
    if (
        profile.resolve() != profile
        or profile.is_relative_to(STATE.resolve())
        or STATE.resolve().is_relative_to(profile)
        or any(c in str(profile) for c in ',\n"')
        or project.is_relative_to(profile)
        or profile.is_relative_to(project)
    ):
        raise ValueError("Use a real profile directory separate from the project")
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in PROVIDER_FILES:
        source = profile / name
        if source.is_symlink():
            raise ValueError(f"Refusing symlink in provider profile: {name}")
        if name in (".codex", ".claude"):
            source.mkdir(mode=0o700, exist_ok=True)
        else:
            # Two projects can initialize the same profile concurrently.
            fd = os.open(profile, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                if not source.exists():
                    with source.open("x") as out:
                        out.write("{}\n")
                if (
                    source.is_symlink()
                    or not source.is_file()
                    or source.stat().st_nlink != 1
                ):
                    raise ValueError(f"Expected a regular provider file: {name}")
            finally:
                os.close(fd)
        mounts.append((source, f"{home}/{name}", True))
    return mounts


def shell_mounts(folder: Path, target: str) -> list[Mount]:
    """The shell settings that exist in a terminal-config folder, read-only."""
    mounts: list[Mount] = []
    for name in SHELL_FILES:
        path = folder / name
        if path.is_symlink():
            raise ValueError(f"Refusing symlink in terminal config: {path}")
        if path.is_file():
            mounts.append((path, f"{target}/{name}", False))
    return mounts


def folder_mounts(
    profile: Path | None,
    env_file: Path | None,
    folder: str = DEDICATED_CONFIG,
    home: str = "/root",
) -> list[Mount]:
    """The whole profile folder, with its shell settings and the environment
    file read-only on top. The folder is shared, not only its history files,
    because zsh replaces its history file when a shell exits."""
    target = f"{folder}/.env"
    if profile is None:
        return [(env_file, target, False)] if env_file else []
    hidden = profile / ".env"
    if hidden.is_symlink():
        raise ValueError(f"Refusing symlink in terminal config: {hidden}")
    mounts = [
        (profile, folder, True),
        *shell_mounts(profile, folder),
    ]
    if env_file is None:
        if hidden.exists():
            mounts.append((Path("/dev/null"), target, False))
        return mounts
    # Mounting inside the folder would create a missing .env on the host.
    mounts.append((env_file, target if hidden.exists() else f"{home}/.env", False))
    if env_file.is_relative_to(profile):
        # Another file in the folder is also visible at its own path.
        path = f"{folder}/{env_file.relative_to(profile)}"
        if path not in [target for _, target, _ in mounts]:
            mounts.append((env_file, path, False))
    return mounts


def profile_mounts(
    profile: Path | None,
    project: Path,
    env_file: Path | None,
    folder: str = DEDICATED_CONFIG,
    home: str = "/root",
) -> list[Mount]:
    """Provider files and, with a profile, its whole folder."""
    mounts = provider_mounts(profile, project, env_file, home)
    providers = [mount for mount in mounts if mount[0] != env_file]
    return [*folder_mounts(profile, env_file, folder, home), *providers]


def validate(
    info: dict[str, Any],
    project: Path,
    bridge: Path,
    volume: str,
    image: str,
    binds: list[Mount] | None = None,
    strict: bool = True,
    seccomp: Path | None = None,
):
    if not (
        info["Image"] == image
        and hardening.check(info, strict, {"/root"} if strict else set(), seccomp)
    ):
        raise ValueError("Unsafe container configuration")
    expected = {
        (f"/workspaces/{project.name}", "bind", str(project), True),
        ("/egress", "bind", str(bridge), False),
        ("/root/.t3", "volume", volume, True),
        # The image again, read-only: t3-pod verify runs its checker from here.
        ("/t3pod", "image", image, False),
    }
    expected.update((dest, "bind", str(src), rw) for src, dest, rw in binds or [])
    hardening.check_mounts(info, expected)


@contextlib.contextmanager
def serving(server: Broker | GitHub | GitLab | Control | relay.Control):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield
    finally:
        server.shutdown()


# A pod's readable name and where it was launched, in its state folder.
POD = "pod.json"
POD_NAME = r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?"


def pods(state: Path | None = None) -> list[dict[str, Any]]:
    """Every named pod's record, with its state folder as "state"."""
    found: list[dict[str, Any]] = []
    for path in sorted((state or STATE).glob(f"*/{POD}")):
        with contextlib.suppress(OSError, ValueError):
            found.append(json.loads(path.read_text()) | {"state": path.parent})
    return found


def pod_project(name: str) -> Path:
    """The launch folder of the pod called ``name``, for --pod."""
    known = pods()
    for pod in known:
        if pod["name"] == name:
            return Path(pod["project"])
    names = ", ".join(sorted(p["name"] for p in known)) or "none yet"
    raise ValueError(f"No pod named {name!r}. Known pods: {names}")


def locked(state: Path) -> bool:
    """Whether a launch holds the session lock in a pod's state folder."""
    try:
        # NFS requires a writable descriptor for an exclusive lock.
        with (state / "lock").open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        pass
    return False


@contextlib.contextmanager
def grant_directory(folder: Path):
    folder.mkdir(mode=0o700)
    try:
        yield folder
    finally:
        shutil.rmtree(folder)


class Workspace:
    def __init__(self, project: Path, create: bool = True):
        self.project = project.resolve()
        check_project(self.project)
        key = hashlib.sha256(os.fsencode(self.project)).hexdigest()[:20]
        self.name = "t3-pod-" + key
        self.devcontainer: Plan | None = None
        # --strict, for both the dedicated image and devcontainers.
        self.strict = False
        self.tailnet: list[str] = []
        self.volume = self.name + "-threads"
        # As in VS Code: same-named clones share T3 and provider history.
        self.folder = f"/workspaces/{self.project.name}"
        self.state = STATE / key
        if create:
            self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.record = self.state / "container"
        # Pods launched before names existed get one when next used.
        if (self.state / "options.json").exists() and not self.pod():
            self.named()

    def pod(self) -> dict[str, Any] | None:
        """This pod's name record, or None before its first launch."""
        path = self.state / POD
        return json.loads(path.read_text()) if path.exists() else None

    @property
    def pod_name(self) -> str:
        return (self.pod() or {}).get("name", self.name)

    def identity(self) -> dict[str, str]:
        """What tells agents in the pod which pod they are in."""
        return {"T3_POD_NAME": self.pod_name, "T3_POD_PROJECT": str(self.project)}

    def named(self, name: str | None = None, **details: object) -> str:
        """Keep this pod's name, or give it ``name`` or its folder's, made
        unique, and record ``details`` of its launch beside it."""
        with (self.state.parent / "names.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            record = self.pod() or {}
            others = pods(self.state.parent)
            taken = {
                p["name"]: p["project"] for p in others if p["state"] != self.state
            }
            if name is not None:
                if not re.fullmatch(POD_NAME, name):
                    raise ValueError(
                        "Use a pod name of up to 40 lowercase letters, digits "
                        "and inner hyphens"
                    )
                if name in taken:
                    raise ValueError(f"Pod name {name} is taken by {taken[name]}")
            elif not (name := record.get("name")):
                base = re.sub(r"[^a-z0-9]+", "-", self.project.name.lower())
                base = base.strip("-")[:37].strip("-") or "pod"
                name, count = base, 1
                while name in taken:
                    count += 1
                    name = f"{base}-{count}"
            record |= {"name": name, "project": str(self.project), **details}
            new = self.state / (POD + ".new")
            new.write_text(json.dumps(record))
            new.replace(self.state / POD)
        return name

    def current(self, ask_podman: bool = True):
        if not self.record.exists():
            raise ValueError("No running session recorded for this project")
        cid = self.record.read_text()
        if not re.fullmatch("[a-f0-9]{64}", cid) or (
            ask_podman
            and podman("container", "inspect", "-f", "{{.Id}}", self.name) != cid
        ):
            raise ValueError("Container identity changed")
        return cid

    @functools.cached_property
    def git(self) -> dict[str, str]:
        """The host's global Git author, and nothing else from its config."""
        env: dict[str, str] = {}
        for key in ("name", "email"):
            try:
                value = subprocess.run(
                    ["git", "config", "--global", "--get", "user." + key],
                    capture_output=True,
                    text=True,
                ).stdout.strip()
            except OSError:
                continue
            if value:
                env[f"GIT_AUTHOR_{key.upper()}"] = value
                env[f"GIT_COMMITTER_{key.upper()}"] = value
        return env

    def saved(self) -> dict[str, Any] | None:
        """The existing container's launch record, or None without a container."""
        record = self.state / "launch.json"
        found = subprocess.run(["podman", "container", "exists", self.name])
        if found.returncode == 1:
            return None
        found.check_returncode()  # Any other failure says nothing.
        return json.loads(record.read_text()) if record.exists() else {}

    def kept(self) -> bool:
        """Whether a default-profile container is kept for this project."""
        return (self.saved() or {}).get("profile") is False

    def reuse(self, launch: dict[str, Any]) -> bool:
        """Keep the saved container if this launch matches it, else remove it."""
        extra = {"t3-pod version": __version__, "git identity": self.git}
        launch = json.loads(json.dumps(launch | extra))
        saved = self.saved()
        if saved is not None:
            changed = [key for key in launch if saved.get(key) != launch[key]]
            if not changed and not self.strict:
                # Stopped, so its next start is validated.
                podman("stop", "-t", "5", self.name)
                return True
            if changed:
                print(f"Recreating the container: {', '.join(changed)} changed")
            podman("rm", "--ignore", "-f", "-t", "5", self.name)
        (self.state / "launch.json").write_text(json.dumps(launch))
        return False

    def finish(self, ready: bool, worked: bool = False) -> None:
        """Keep a default-profile container that started T3, in this launch or
        (``worked``) an earlier one, for the next launch. A new one that failed,
        such as a hook stopped by a download, is not reused."""
        keep = not self.strict and (ready or worked)
        if not keep:
            # First, so that a container Podman fails to remove is not reused.
            (self.state / "launch.json").unlink(missing_ok=True)
        command = ("stop", "--ignore") if keep else ("rm", "--ignore", "-f")
        try:
            podman(*command, "-t", "5", self.name)
        except (OSError, subprocess.SubprocessError) as error:
            if ready:
                raise
            # Do not hide why the launch failed.
            print(f"{self.name} may still be running: {error}", file=sys.stderr)
        finally:
            self.record.unlink(missing_ok=True)
        if keep and not ready:
            print(
                "Kept this project's container. If it keeps failing to start, "
                "t3-pod reset removes it and what was installed in it.",
                file=sys.stderr,
            )

    def running(self) -> bool:
        """Whether a launch holds this project's session lock."""
        return locked(self.state)

    def neighbours(self) -> list[dict[str, Any]]:
        """Other running pods that mount this project, as a parent's
        devcontainer can."""
        return [
            pod
            for pod in pods(self.state.parent)
            if pod["state"] != self.state
            and self.project.is_relative_to(pod.get("root", pod["project"]))
            and locked(pod["state"])
        ]

    @contextlib.contextmanager
    def attached(self, kind: str = "terminals"):
        """Mark this terminal as attached to the session while it runs."""
        folder = self.state / kind
        folder.mkdir(mode=0o700, exist_ok=True)
        path = folder / str(os.getpid())
        # Publish only locked markers so a concurrent count cannot reap a
        # new attachment as a crashed one.
        pending = path.with_name("." + path.name)
        with pending.open("w") as mark:
            fcntl.flock(mark, fcntl.LOCK_EX)
            pending.replace(path)
            try:
                yield
            finally:
                path.unlink(missing_ok=True)

    def terminals(self, kind: str = "terminals") -> int:
        """Count the attached terminals, forgetting any that crashed."""
        count = 0
        for path in (self.state / kind).glob("[0-9]*"):
            try:
                # NFS requires a writable descriptor for an exclusive lock.
                with path.open("r+") as mark:
                    fcntl.flock(mark, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    path.unlink()
            except BlockingIOError:
                count += 1
            except FileNotFoundError:
                pass
        return count

    def reset(self) -> None:
        with (self.state / "lock").open("w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("Session running. Exit it first.") from None
            podman("rm", "--ignore", "-f", "-t", "5", self.name)
            (self.state / "launch.json").unlink(missing_ok=True)
            (self.state / "options.json").unlink(missing_ok=True)
            tailnet.cleanup(self.state)
            identity = self.state / "tailscale"
            if identity.exists():
                if not tailnet.logout(self.state):
                    print(
                        "Warning: could not sign out of Tailscale. The device "
                        "stays authorised until you remove it or its key expires.",
                        file=sys.stderr,
                    )
                shutil.rmtree(identity)
                print(
                    "Forgot Tailscale identity. Remove the device in the "
                    "Tailscale admin console."
                )

    @contextlib.contextmanager
    def verification(
        self, bridge: Path, policy: Policy, profile: Path | None, env_file: Path | None
    ):
        """Refresh expectations on the read-only bridge even on container reuse."""
        plan = self.devcontainer
        scratch = plan.folder_in_pod if plan else self.folder
        if plan and not plan.workspace[2]:
            # workspaceFolder may be the read-only parent of the project.
            scratch = next(
                dst for src, dst, rw in plan.binds if src == self.project and rw
            )
        home = plan.home if plan else "/root"
        config = plan.terminal_config if plan else DEDICATED_CONFIG
        folder: list[Mount] = []
        if profile and (not plan or plan.replaced):
            folder = folder_mounts(profile, env_file, config, home)
        sentinel = self.state / "host-only"
        sentinel.touch()
        settings = {
            "strict": self.strict,
            "home": home,
            "config": config,
            # The shared folder, or --strict --isolated's temporary one.
            "config_mounted": bool(folder)
            or (plan is not None and config in plan.tmpfs(profile)),
            "shared": profile is not None,
            "env": env_file is not None,
            # Not a .env hidden under /dev/null, which the checker allows for.
            "readonly": [d for s, d, rw in folder if not rw and s != Path("/dev/null")],
            "sentinel": str(sentinel),
            "devcontainer": plan is not None,
            "workspace": scratch,
            "pypi": "allow" if destination("pypi.org:443", policy.launch) else "deny",
        }
        with grant_directory(bridge):
            (bridge / "verify.json").write_text(json.dumps(settings))
            yield

    @property
    def bridge(self) -> Path:
        runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
        return Path(runtime, "t3-pod", self.state.name)

    def managed_policy(self, bridge: Path, *, devcontainer: bool) -> Path:
        settings = json.loads((Path(__file__).parent / "image/policy.json").read_text())
        settings["limits"]["linkedEnvironments"] = bool(self.tailnet)
        if devcontainer:
            instances = settings["limits"]["providers"]["instances"]
            instances["claudeAgent"]["binaryPath"] = "/t3pod/usr/local/bin/claude"
            instances["codex"]["binaryPath"] = "/t3pod/opt/codex/bin/codex"
        # A changed bind source also invalidates a kept devcontainer.
        policy = bridge / ("linked-policy.json" if self.tailnet else "policy.json")
        policy.write_text(json.dumps(settings))
        return policy

    @contextlib.contextmanager
    def session(
        self,
        allowed: set[str] | None = None,
        profile: Path | None = None,
        env_file: Path | None = None,
        mounts: tuple[tuple[Path, bool], ...] = (),
        tcp: tuple[relay.Grant, ...] = (),
        forwards: tuple[str, ...] = (),
    ):
        with (self.state / "lock").open("w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError(
                    "Session running. Use shell, window, verify or stop."
                ) from None
            # A crash can leave the kept ID's grant directory behind. Never
            # carry grants over or let stale sockets block the new session.
            if self.record.exists():
                stale = self.record.read_text()
                if re.fullmatch("[a-f0-9]{64}", stale):
                    shutil.rmtree(self.state / stale, ignore_errors=True)
            # A kept container binds the same path at every start. The state
            # directory can be on NFS, which keep-id bind sources cannot reach.
            bridge = self.bridge
            bridge.parent.mkdir(mode=0o700, exist_ok=True)
            shutil.rmtree(bridge, ignore_errors=True)
            policy = Policy(allowed)
            with (
                tailnet.session(self.state, self.pod_name, self.tailnet) as node,
                self.verification(bridge, policy, profile, env_file),
                Broker(
                    bridge / "proxy", policy, node, reserve_tailnet=bool(self.tailnet)
                ) as broker,
                serving(broker),
                (
                    self.devcontainer.container(self, bridge, profile, env_file, mounts)
                    if self.devcontainer
                    else self.container(bridge, profile, env_file, mounts)
                ) as cid,
                grant_directory(self.state / cid) as folder,
                GitHub(bridge / "github", folder, policy) as gh,
                serving(gh),
                GitLab(bridge / "gitlab", folder, policy) as gl,
                serving(gl),
                address(folder) as path,
                Control(path, policy, gl.update) as control,
                serving(control),
                relay.control(folder, tcp, forwards) as grants,
                serving(grants),
            ):
                if node:
                    (folder / "tailnet").write_text("\n".join(self.tailnet))
                if self.devcontainer:
                    (folder / "devcontainer").touch()
                yield cid, broker, grants

    @contextlib.contextmanager
    def container(
        self,
        bridge: Path,
        profile: Path | None,
        env_file: Path | None,
        mounts: tuple[tuple[Path, bool], ...],
    ):
        image = workspace_image()
        binds = extra_mounts(mounts, self.project, profile, env_file)
        binds.extend(profile_mounts(profile, self.project, env_file))
        if self.tailnet:
            policy = self.managed_policy(bridge, devcontainer=False)
            binds.append((policy, "/etc/t3code/policy.json", False))
        # Podman copies the rules into the container at create. The pod cannot
        # write the state directory.
        seccomp = self.state / "seccomp.json"
        rules = hardening.seccomp_profile()
        seccomp.write_text(rules)
        extra = hardening.run_args(self.strict, seccomp)
        for name, value in self.git.items():
            extra += ["-e", f"{name}={value}"]
        if self.strict:
            extra += ["--tmpfs", "/root:rw,mode=700,U,notmpcopyup"]
        for source, dest, rw in binds:
            mode = "rw" if rw else "ro"
            extra.extend(
                [
                    "--mount",
                    f"type=bind,src={source},dst={dest},{mode},bind-nonrecursive",
                ]
            )
        mounted = [[str(s), d, w] for s, d, w in binds]
        for name, value in self.identity().items():
            extra += ["-e", f"{name}={value}"]
        launch = {
            "workspace": "dedicated",
            "image": image,
            "profile": self.strict,
            "pod name": self.pod_name,
        }
        digest = hashlib.sha256(rules.encode()).hexdigest()
        reused = self.reuse(launch | {"mounts": mounted, "seccomp profile": digest})
        if reused:
            cid = podman(
                *hardening.QUIET, "container", "inspect", "-f", "{{.Id}}", self.name
            )
        else:
            cid = podman(
                "create",
                "--name",
                self.name,
                "-e",
                "HOME=/root",
                "--log-driver=k8s-file",
                "--mount",
                f"type=bind,src={self.project},dst={self.folder},bind-nonrecursive",
                f"--workdir={self.folder}",
                f"--mount=type=image,src={image},dst=/t3pod",
                "--mount",
                f"type=bind,src={bridge},dst=/egress,ro,bind-nonrecursive",
                "-v",
                f"{self.volume}:/root/.t3",
                "-e",
                f"T3_POD_SHARED={int(profile is not None)}",
                "-e",
                f"T3_POD_ENV={int(env_file is not None)}",
                *extra,
                image,
            )
        ready = False
        worked = reused
        try:
            info = json.loads(podman(*hardening.QUIET, "container", "inspect", cid))[0]
            worked = False  # Never keep a container that fails the checks.
            validate(
                info,
                self.project,
                bridge,
                self.volume,
                image,
                binds,
                self.strict,
                seccomp,
            )
            worked = reused
            podman("start", cid)
            self.record.write_text(cid)
            if not self.strict:
                hardening.apt(cid)
            ready = hardening.ready(cid)
            if not ready:
                raise ValueError("T3 did not start. Check podman logs " + cid)
            yield cid
        finally:
            self.finish(ready, worked)
