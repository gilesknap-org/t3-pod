"""Launch a project's own devcontainer with the dedicated workspace's hardening.

The pinned devcontainer CLI runs ``up`` through the Podman wrapper in
:mod:`t3_pod.engine`, so initializeCommand, the image build, features, mounts
and lifecycle hooks behave as in VS Code. This version supports
python-copier-template devcontainers. They run as root in the default rootless
mapping, which is the host user, with a writable system and apt; ``--strict``
runs them as their uid-1000 user with a read-only system instead.
"""

import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from collections.abc import Generator
from dataclasses import dataclass, field
from http.client import HTTPException
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from . import engine, hardening
from .runtime import (
    STATE,
    TERMINAL_CONFIG,
    Mount,
    container_storage,
    extra_mounts,
    profile_mounts,
    profile_path,
    provider_mounts,
    workspace_image,
)
from .terminal import ask, detail, display, heading
from .tls import tls_context

if TYPE_CHECKING:
    from .runtime import Workspace

CLI = "0.92.0"
SHA256 = "377d0455fd852e5b0055a27ea7e0067c9ca3dac726e0e36506cd5a69d54998fb"
CACHE = Path.home() / ".cache/t3-pod"
CONFIG = Path(".devcontainer/devcontainer.json")
USER = "ubuntu"
HOME = "/home/ubuntu"
PATH = "/t3pod/opt/t3:/t3pod/opt/codex/bin:/t3pod/usr/local/bin"
HOOKS = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
)
SKILLS = "/t3pod/etc/codex/skills"
SKILL_NAMES = ("gh-auth", "verify-sandbox", "t3-pod")


def config_file(project: Path) -> Path | None:
    file = project / CONFIG
    return file if file.is_file() else None


def archive() -> bytes:
    """Return the pinned CLI tarball, downloading it once into the cache."""
    path = CACHE / f"devcontainer-cli-{CLI}.tgz"
    cached = path.is_file()
    if cached:
        data = path.read_bytes()
    else:
        url = f"https://registry.npmjs.org/@devcontainers/cli/-/cli-{CLI}.tgz"
        print(f"Downloading devcontainer CLI {CLI} from npm", flush=True)
        try:
            with urllib.request.urlopen(
                url, timeout=60, context=tls_context()
            ) as response:
                data = response.read(8 << 20)
        except (OSError, HTTPException, ValueError) as error:
            raise ValueError(
                f"Cannot download devcontainer CLI {CLI}: {error}"
            ) from None
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError(f"Invalid devcontainer CLI checksum. Remove {path}")
    if not cached:
        try:
            CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as temp:
                temp.write(data)
            Path(temp.name).replace(path)
        except OSError as error:
            raise ValueError(f"Cannot cache the devcontainer CLI: {error}") from None
    return data


def node() -> str:
    try:
        path = distribution("nodejs-wheel-binaries").locate_file(
            "nodejs_wheel/bin/node"
        )
    except PackageNotFoundError:
        raise ValueError(
            "Devcontainers need the installed t3-pod package with its Node "
            "dependency. Install it with uv tool install."
        ) from None
    return str(path)


def cli(folder: Path) -> list[str]:
    bundle = folder / "devcontainer.js"
    with tarfile.open(fileobj=io.BytesIO(archive())) as tar:
        script = tar.extractfile("package/dist/spec-node/devContainersSpecCLI.js")
        if script is None:
            raise ValueError("Missing devcontainer CLI bundle")
        bundle.write_bytes(script.read())
    return [node(), str(bundle)]


def parse_mount(value: Any) -> Mount:
    """Accept bind and named volume mounts: (source, target, writable)."""
    if isinstance(value, str):
        items = [part.partition("=")[::2] for part in value.split(",")]
    elif isinstance(value, dict):
        items = list(cast(dict[str, Any], value).items())
    else:
        raise ValueError("Invalid devcontainer mount")
    aliases = {"src": "source", "dst": "target", "destination": "target"}
    aliases["ro"] = "readonly"
    fields: dict[str, Any] = {}
    for key, val in items:
        fields[aliases.get(key, key)] = val
    fields.pop("consistency", None)
    kind = fields.pop("type", None)
    readonly = fields.pop("readonly", False) in ("", "true", True)
    source, target = fields.pop("source", ""), fields.pop("target", "")
    if fields or not isinstance(source, str) or not isinstance(target, str):
        raise ValueError(f"Unsupported devcontainer mount: {value!r}")
    if not target.startswith("/") or any(c in source + target for c in ',"\n'):
        raise ValueError(f"Unsupported devcontainer mount: {value!r}")
    if kind == "bind" and source.startswith("/"):
        return (Path(source).resolve(), target, not readonly)
    if kind == "volume" and re.fullmatch(r"\w[\w.-]*", source):
        return (Path(source), target, not readonly)
    raise ValueError(f"Use bind or named volume mounts, not {value!r}")


def mount_string(kind: str, source: str, target: str, writable: bool) -> str:
    # Non-recursive: a read-only bind leaves submounts writable on RHEL 8.
    extra = ",bind-nonrecursive" if kind == "bind" else ""
    return f"type={kind},source={source},target={target}{extra}" + (
        "" if writable else ",readonly"
    )


def protected() -> list[Path]:
    """Host code and state that no writable mount may contain."""
    paths = [
        Path(__file__).parent,
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.executable),
        STATE,
        Path.home() / ".config/t3-pod",
        profile_path(None),
    ]
    return [p.resolve() for p in paths]


SOCKETS = "a host Podman or Docker socket, which gives full control of your account"
VALUED = (
    *("--security-opt", "--net", "--network", "--device"),
    *("-e", "--env", "-v", "--volume", "--mount"),
)


def reserved(name: str) -> bool:
    """Settings t3-pod owns or that point at a container engine."""
    if name in ("DOCKER_HOST", "CONTAINER_HOST"):
        raise ValueError(f"{name} refers to {SOCKETS}. Remove it.")
    return name.startswith("T3_POD_") or name in (
        "HTTPS_PROXY",
        "https_proxy",
        "HOME",
        "IS_SANDBOX",
    )


def engine_socket(source: Path) -> bool:
    """Whether a host path is, or contains, a Podman or Docker endpoint."""
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
    endpoints = [
        runtime / "podman/podman.sock",
        runtime / "docker.sock",
        Path("/run/podman/podman.sock"),
        Path("/run/docker.sock"),
        Path("/var/run/docker.sock"),
        Path.home() / ".docker/run/docker.sock",
    ]
    return source.is_socket() or any(e.is_relative_to(source) for e in endpoints)


def volume_mount(value: str) -> dict[str, Any]:
    """Convert -v SOURCE:TARGET[:OPTIONS] to the mounts form."""
    source, _, rest = value.partition(":")
    target, _, options = rest.partition(":")
    flags = set(options.split(",")) - {"", "rw", "z", "Z"}
    if flags - {"ro"}:
        raise ValueError(f"Unsupported volume options in runArgs: {value!r}")
    kind = "bind" if source.startswith("/") else "volume"
    mount = {"type": kind, "source": source, "target": target}
    return mount | ({"readonly": True} if "ro" in flags else {})


def run_args(args: list[Any]) -> tuple[dict[str, str], list[Any], list[str]]:
    """Merge a project's runArgs: (environment, mounts, dropped for display)."""
    env: dict[str, str] = {}
    mounts: list[Any] = []
    dropped: list[str] = []
    items = [str(a) for a in args]
    while items:
        item = items.pop(0)
        flag, equals, value = item.partition("=")
        if flag not in VALUED:
            raise ValueError(f"Unsupported runArgs option {item!r}")
        if not equals:
            if not items:
                raise ValueError(f"Missing value for runArgs option {flag!r}")
            value = items.pop(0)
        shown = f"{flag}={value}"
        if flag == "--security-opt":
            if value == "unmask=/proc/*":
                dropped.append(shown)
            elif value not in ("label=disable", "label=type:container_runtime_t"):
                raise ValueError(f"Unsupported runArgs option {shown!r}")
            # Both disable labelling, as t3-pod does already.
        elif flag in ("--net", "--network"):
            if value != "host":
                raise ValueError(f"Unsupported runArgs option {shown!r}")
            dropped.append(shown)
        elif flag == "--device":
            # A claude-sandbox jail leftover. t3-pod has no tunnel device.
            if value != "/dev/net/tun":
                raise ValueError(f"Unsupported runArgs option {shown!r}")
        elif flag in ("-e", "--env"):
            name, equals, setting = value.partition("=")
            if not equals or not name or "$" in name:
                raise ValueError(f"Unsupported runArgs environment {value!r}")
            if reserved(name):
                raise ValueError(f"runArgs cannot set {name}, which t3-pod sets")
            env[name] = setting
        elif flag == "--mount":
            mounts.append(value)
        else:
            mounts.append(volume_mount(value))
    return env, mounts, dropped


@dataclass
class Plan:
    """A project's resolved devcontainer configuration and its approval."""

    project: Path
    name: str
    state: Path
    config: dict[str, Any]
    workspace: Mount
    folder_in_pod: str
    binds: list[Mount] = field(default_factory=list[Mount])
    volumes: list[tuple[str, str, str]] = field(
        default_factory=list[tuple[str, str, str]]
    )
    dropped: list[str] = field(default_factory=list[str])
    env: dict[str, str] = field(default_factory=dict[str, str])
    # Where the project mounts terminal-config, which the profile replaces.
    replaced: str | None = None
    strict: bool = False
    folder: Path = Path()
    command: list[str] = field(default_factory=list[str])

    @property
    def file(self) -> Path:
        return self.project / CONFIG

    @property
    def user(self) -> str:
        return USER if self.strict else "root"

    @property
    def home(self) -> str:
        return HOME if self.strict else "/root"

    @property
    def terminal_config(self) -> str:
        return self.replaced or TERMINAL_CONFIG

    @property
    def label(self) -> str:
        return f"{engine.LABEL}={self.name}"

    def args(self) -> list[str]:
        return [
            "--docker-path",
            str(self.folder / "podman"),
            "--workspace-folder",
            str(self.project),
            "--config",
            str(self.file),
            "--override-config",
            str(self.folder / "override.json"),
            "--id-label",
            self.label,
            "--mount-workspace-git-root",
            "false",
        ]

    def exec(self, *command: str) -> list[str]:
        """Run a command with the hooks' environment and the tools on PATH."""
        return [
            *self.command,
            "exec",
            *self.args(),
            "sh",
            "-c",
            f'export PATH={PATH}:"$PATH"; exec "$@"',
            "sh",
            *command,
        ]

    def dockerfile(self) -> Path | None:
        build: dict[str, Any] = self.config.get("build") or {}
        name = self.config.get("dockerFile", build.get("dockerfile"))
        return Path(os.path.abspath(self.file.parent / name)) if name else None

    def context(self) -> Path | None:
        if not (dockerfile := self.dockerfile()):
            return None
        # The CLI defaults to the Dockerfile's directory, but resolves an
        # explicit context relative to devcontainer.json (also for dockerFile).
        build = self.config if "dockerFile" in self.config else self.config["build"]
        name = build.get("context")
        return (
            Path(os.path.abspath(self.file.parent / name))
            if name
            else dockerfile.parent
        )

    def fingerprint(self) -> str:
        """Track config and Dockerfile edits for kept containers."""
        digest = hashlib.sha256()
        files = sorted(p for p in self.file.parent.rglob("*") if p.is_file())
        if (dockerfile := self.dockerfile()) and dockerfile.is_file():
            files.append(dockerfile.resolve())
        for path in files:
            digest.update(str(path).encode() + b"\0" + path.read_bytes())
        return digest.hexdigest()

    def approval_inputs(self) -> tuple[str, str]:
        """Return the digest and any reason approval cannot be remembered."""
        digest = hashlib.sha256()
        reason = self.review_reason()

        def include(path: Path) -> None:
            nonlocal reason
            info = path.lstat()
            digest.update(
                os.fsencode(path) + b"\0" + str(info.st_mode).encode() + b"\0"
            )
            if stat.S_ISDIR(info.st_mode):
                for child in sorted(path.iterdir()):
                    include(child)
                    if reason:
                        break
            elif stat.S_ISREG(info.st_mode):
                with path.open("rb") as stream:
                    digest.update(hashlib.file_digest(stream, "sha256").digest())
            else:
                reason = f"Symlink or special file {str(path)!r}"

        roots = {self.file.parent}
        if dockerfile := self.dockerfile():
            digest.update(os.fsencode(dockerfile) + b"\0")
            roots.add(dockerfile)
        # Editing source should not discard a kept container. Only approval
        # needs the whole context, including ignored and untracked files.
        if context := self.context():
            digest.update(os.fsencode(context) + b"\0")
            roots.add(context)
        for path in sorted(roots):
            if reason:
                break
            if any(parent in roots for parent in path.parents):
                continue
            try:
                if not path.is_relative_to(self.project) or path.resolve() != path:
                    reason = f"External or linked input {str(path)!r}"
                else:
                    include(path)
            except OSError as error:
                reason = f"Cannot fingerprint {str(error.filename)!r}"
        return digest.hexdigest(), reason

    def review_reason(self) -> str:
        # Arbitrary shell, argv and object commands can load further scripts.
        # Allow only the template's simple mkdir with a literal absolute path.
        command = self.config.get("initializeCommand")
        if command is not None and not (
            isinstance(command, str) and re.fullmatch(r"mkdir -p /[\w./-]+", command)
        ):
            return "initializeCommand may load other files"
        build: dict[str, Any] = self.config.get("build") or {}
        if build.get("options"):
            return "Build options may add other inputs"
        return ""

    def summary(self) -> None:
        source, target, writable = self.workspace
        detail(f"Project devcontainer: {str(self.file)!r}")
        if source == self.project:
            detail(f"Writable workspace {str(source)!r} -> {target!r}")
        elif not self.project.is_relative_to(source):
            access = "Writable" if writable else "Read-only"
            detail(f"{access} workspace mount {str(source)!r} -> {target!r}")
        elif writable:
            detail(
                f"Writable parent workspace {str(source)!r} -> {target!r} "
                "(--writable-parent: every sibling folder is writable)"
            )
        else:
            detail(
                f"Read-only parent workspace {str(source)!r} -> {target!r} "
                "(project writable)"
            )
        if self.replaced:
            detail(
                f"Terminal-config mount {display(self.replaced)}: your provider "
                "profile's folder, read/write, or nothing with --isolated."
            )
        for source, target, writable in self.binds:
            access = "read/write" if writable else "read-only"
            detail(f"Project mount {str(source)!r} -> {target!r} ({access})")
        for original, renamed, target in self.volumes:
            detail(f"Volume {original!r} -> {target!r} uses t3-pod-only {renamed!r}")
        if self.dropped:
            detail("Dropped runArgs: " + display(" ".join(self.dropped)))
        hooks = [h for h in HOOKS if h in self.config]
        if hooks:
            detail("Lifecycle hooks run in the pod: " + ", ".join(hooks))

    def approve(self, yes: bool) -> bool:
        """Return whether host-side code needed interactive review."""
        # Named on every launch, not only when the configuration changes.
        if self.workspace[0] != self.project and self.workspace[2]:
            print(
                f"Agents can edit all of {str(self.workspace[0])!r}, including "
                "other projects' .git/hooks and settings that run on your host."
            )
        record = self.state / "devcontainer-approval"
        digest, reason = self.approval_inputs()
        previous = record.read_text() if record.exists() else ""
        if reason:
            reason = f"{reason}. Interactive approval is required on every launch."
            if yes:
                raise ValueError(f"{reason} Launch without --yes.")
        elif previous == digest:
            return False
        if yes:
            # An agent-planted configuration never runs unattended.
            raise ValueError(
                f"{display(self.file)} or its build inputs changed "
                "since you approved them. Launch without --yes to review the changes."
                if previous
                else "The first launch of a devcontainer must be approved "
                "interactively once. Launch without --yes."
            )
        heading("Devcontainer host access")
        if reason:
            detail(reason)
        self.summary()
        # A review-only record can flag config edits but never authorises a launch.
        if reason:
            digest = "review:" + self.fingerprint()
        status = "Review" if previous == digest else "Changed" if previous else "New"
        print()
        detail(f"{status} devcontainer. These run on your host with network access:")
        if "initializeCommand" in self.config:
            command = self.config["initializeCommand"]
            detail(f"  initializeCommand: {json.dumps(command)}")
        if dockerfile := self.dockerfile():
            detail(
                f"  Podman build of {str(dockerfile)!r}"
                f" with context {str(self.context())!r}"
            )
        build: dict[str, Any] = self.config.get("build") or {}
        if build.get("options"):
            detail(f"  Podman build options: {json.dumps(build['options'])}")
        features: dict[str, Any] = self.config.get("features") or {}
        for feature in features:
            detail(f"  Feature {display(feature)}")
        names = sorted(set(re.findall(r"\$\{localEnv:(\w+)", self.file.read_text())))
        if names:
            detail("  Host variables copied: " + ", ".join(names))
        if ask(
            "Approve this devcontainer's host commands and build? [y/N] ", grouped=True
        ).lower() not in ("y", "yes"):
            raise ValueError("Devcontainer not approved")
        record.write_text(digest)
        return True

    def tmpfs(self, profile: Path | None) -> dict[str, int]:
        """The strict profile's tmpfs mounts and modes: its system is read-only."""
        if not self.strict:
            return {}
        # Without the user's folder, shells still need to write their history.
        empty = {self.replaced: 700} if self.replaced and not profile else {}
        return {self.home: 700, "/var/devcontainer": 755, **empty}

    def override(self, run: list[str]) -> dict[str, Any]:
        config = dict(self.config)
        config.pop("configFilePath", None)
        source, target, _ = self.workspace
        config["workspaceMount"] = mount_string(
            "bind", str(source), target, self.workspace[2]
        )
        config["workspaceFolder"] = self.folder_in_pod
        renamed = {target: name for _, name, target in self.volumes}
        config["mounts"] = [
            mount_string("bind", str(s), t, w) for s, t, w in self.binds
        ] + [mount_string("volume", n, t, True) for t, n in renamed.items()]
        config["runArgs"] = run
        env: dict[str, Any] = {**(config.get("containerEnv") or {}), **self.env}
        for name in ("NO_PROXY", "no_proxy"):
            # The project's own exceptions replace ours: keep loopback in them.
            if name in env:
                env[name] = f"{env[name]},{hardening.LOOPBACK}".lstrip(",")
        if env:
            config["containerEnv"] = env
        config["containerUser"] = config["remoteUser"] = self.user
        config["updateRemoteUserUID"] = False
        return config

    def up(self) -> str:
        """Run devcontainer up with live progress. Return the container ID."""
        result = subprocess.run(
            [
                *self.command,
                "up",
                *self.args(),
                "--skip-post-attach",
                "--buildkit",
                "never",
                "--update-remote-user-uid-default",
                "never",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        )
        refusal = self.folder / "refusal"
        if refusal.exists():
            raise ValueError(refusal.read_text())
        outcome: dict[str, str] = {}
        with contextlib.suppress(IndexError, ValueError):
            outcome = json.loads(result.stdout.strip().splitlines()[-1])
        checked = self.folder / "checked"
        if (
            result.returncode
            or outcome.get("outcome") != "success"
            or not checked.exists()
            or outcome.get("containerId") != checked.read_text()
        ):
            message = outcome.get("message") or "see the output above"
            raise ValueError(f"Devcontainer failed: {message}")
        return outcome["containerId"]

    @contextlib.contextmanager
    def container(
        self,
        workspace: "Workspace",
        bridge: Path,
        profile: Path | None,
        env_file: Path | None,
        mounts: tuple[tuple[Path, bool], ...],
    ) -> Generator[str]:
        image = workspace_image()
        binds = extra_mounts(mounts, self.workspace[0], profile, env_file)
        # As in the dedicated image, but the whole profile folder only where
        # the project mounts terminal-config.
        if self.replaced:
            binds += profile_mounts(
                profile, self.workspace[0], env_file, self.replaced, self.home
            )
        else:
            binds += provider_mounts(profile, self.workspace[0], env_file, self.home)
        if profile:
            # Claude's managed skills, without writing to the shared ~/.claude.
            for name in SKILL_NAMES:
                skill = bridge / name
                skill.mkdir()
                (skill / "SKILL.md").symlink_to(f"{SKILLS}/{name}/SKILL.md")
                binds.append((skill, f"/etc/claude-code/.claude/skills/{name}", False))
        policy = workspace.managed_policy(bridge, devcontainer=True)
        volume = workspace.name + "-devcontainer-threads"
        home = self.home
        run = [f"--name={self.name}", *hardening.run_args(self.strict)]
        tmpfs = self.tmpfs(profile)
        run += [f"--tmpfs={path}:rw,mode={mode},U" for path, mode in tmpfs.items()]
        run += [
            f"--mount=type=image,src={image},dst=/t3pod",
            f"--mount=type=bind,src={bridge},dst=/egress,ro,bind-nonrecursive",
            f"--mount=type=bind,src={policy},dst=/etc/t3code/policy.json,ro",
            f"--mount=type=volume,src={volume},dst={home}/.t3",
        ]
        for source, target, writable in binds:
            mode = "rw" if writable else "ro"
            run.append(
                f"--mount=type=bind,src={source},dst={target},{mode},bind-nonrecursive"
            )
        expected = [
            ("/t3pod", "image", image, False),
            ("/egress", "bind", str(bridge.resolve()), False),
            ("/etc/t3code/policy.json", "bind", str(policy.resolve()), False),
            (f"{home}/.t3", "volume", volume, True),
            (self.workspace[1], "bind", str(self.workspace[0]), self.workspace[2]),
            *((t, "bind", str(s.resolve()), w) for s, t, w in self.binds),
            *((t, "volume", n, True) for _, n, t in self.volumes),
            *((t, "bind", str(s.resolve()), w) for s, t, w in binds),
        ]
        (self.folder / "expected.json").write_text(
            json.dumps(
                {
                    "name": self.name,
                    "home": home,
                    "user": self.user,
                    "strict": self.strict,
                    "tmpfs": list(tmpfs),
                    "mounts": expected,
                }
            )
        )
        self.env |= workspace.git | workspace.identity()
        (self.folder / "override.json").write_text(json.dumps(self.override(run)))
        for name in ("checked", "relays", "refusal", "unsafe"):
            (self.folder / name).unlink(missing_ok=True)
        # The CLI restarts a kept container that it finds by its label.
        reused = workspace.reuse(
            {
                "workspace": "devcontainer",
                "devcontainer configuration": self.fingerprint(),
                "profile": self.strict,
                "mounts": expected,
                "pod name": workspace.pod_name,
            }
        )
        ready = False
        try:
            cid = self.up()
            workspace.record.write_text(cid)
            # The dedicated image's start script, for this user's home.
            sources = " ".join(f"{SKILLS}/{name}" for name in SKILL_NAMES)
            start = f"mkdir -p ~/.agents/skills; ln -sfn {sources} ~/.agents/skills/; "
            if not profile:
                start += (
                    f"mkdir -p ~/.claude/skills; ln -sfn {sources} ~/.claude/skills/; "
                )
            config = shlex.quote(self.terminal_config)
            if env_file:
                # With --env-file, ~/.env can be the mount itself.
                start += f"[ ! -e {config}/.env ] || ln -sfn {config}/.env ~/.env; "
            if profile or env_file:
                # A project can mount the folder here itself.
                start += (
                    "mkdir -p ~/.config; [ -d ~/.config/terminal-config ] || "
                    f"ln -sfn {config} ~/.config/terminal-config; "
                )
            # Opt Node's fetch into HTTPS_PROXY even on a kept container.
            start += (
                "export NODE_USE_ENV_PROXY=1; "
                "exec t3 --no-browser --port 3773 --auto-bootstrap-project-from-cwd"
            )
            # Keep the last session's log: the window reads this one's pairing link.
            log_path = workspace.state / "t3.log"
            with contextlib.suppress(FileNotFoundError):
                log_path.replace(log_path.with_suffix(".log.1"))
            with log_path.open("wb") as log:
                t3 = subprocess.Popen(
                    self.exec("sh", "-c", start),
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            try:
                ready = hardening.ready(cid)
                if not ready:
                    raise ValueError(f"T3 did not start. See {log_path}")
                yield cid
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(t3.pid, signal.SIGTERM)
                t3.wait()
        finally:
            workspace.finish(ready, reused and not (self.folder / "unsafe").exists())


def plan(workspace: "Workspace", writable_parent: bool = False) -> Plan:
    """Resolve the project's configuration through the pinned CLI."""
    folder = workspace.state / "devcontainer"
    with (workspace.state / "lock").open("w") as lock:
        # The wrapper folder belongs to a running session.
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(
                "Session running. Use shell, window, verify or stop."
            ) from None
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(mode=0o700)
        command = cli(folder)
        engine.script(folder)
    project = workspace.project
    result = subprocess.run(
        [
            *command,
            "read-configuration",
            "--docker-path",
            str(folder / "podman"),
            "--workspace-folder",
            str(project),
            "--config",
            str(project / CONFIG),
            "--id-label",
            f"{engine.LABEL}={workspace.name}",
            "--mount-workspace-git-root",
            "false",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    try:
        data = json.loads(result.stdout)
        config: dict[str, Any] = data["configuration"]
        resolved: dict[str, str] = data["workspace"]
    except (ValueError, KeyError, TypeError):
        raise ValueError(
            f"Cannot read {project / CONFIG}: {result.stderr.strip()[-500:]}"
        ) from None
    if "dockerComposeFile" in config:
        raise ValueError("Docker Compose devcontainers are unsupported")
    if config.get("privileged") or config.get("capAdd") or config.get("securityOpt"):
        raise ValueError("Privileged devcontainers are unsupported")
    workspace_mount = parse_mount(resolved["workspaceMount"])
    if not workspace_mount[2] or not str(workspace_mount[0]).startswith("/"):
        raise ValueError("Expected a writable workspace bind mount")
    result_plan = Plan(
        project,
        workspace.name,
        workspace.state,
        config,
        workspace_mount,
        resolved["workspaceFolder"],
        strict=workspace.strict,
        folder=folder,
        command=command,
    )
    parent, target, _ = workspace_mount
    if parent != project and project.is_relative_to(parent) and not writable_parent:
        # Siblings' hooks and editor settings run on the host: keep them
        # read-only and bind only the project writable below the parent.
        result_plan.workspace = (parent, target, False)
        inner = f"{target.rstrip('/')}/{project.relative_to(parent)}"
        result_plan.binds.append((project, inner, True))
    containers: dict[str, Any] = config.get("containerEnv") or {}
    for name in containers:
        if reserved(name):
            raise ValueError(f"containerEnv cannot set {name}, which t3-pod sets")
    args: list[Any] = config.get("runArgs") or []
    env, extra, result_plan.dropped = run_args(args)
    result_plan.env = env
    declared: list[Any] = config.get("mounts") or []
    login = profile_path(None)
    for value in [*declared, *extra]:
        source, target, writable = parse_mount(value)
        if source.is_absolute() and engine_socket(source):
            raise ValueError(f"Mount {str(source)!r} exposes {SOCKETS}")
        if source == login:
            # Mounted at launch from the profile in use, with its shell
            # settings and .env read-only, or not at all with --isolated.
            result_plan.replaced = target
        elif source.is_absolute():
            result_plan.binds.append((source, target, writable))
        else:
            # Shared caches also serve unsandboxed VS Code containers.
            renamed = f"{workspace.name}-cache-{source}"
            result_plan.volumes.append((str(source), renamed, target))
    guarded = protected()
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    private = [Path.home(), login, STATE, Path.home() / ".config/t3-pod", runtime]
    agents = ("docker", "gcr", "gnupg", "keyring", "systemd", "t3-pod")
    sockets = [Path(runtime).resolve() / name for name in agents]
    storage = [p.resolve() for p in container_storage()]
    for source, _, writable in [result_plan.workspace, *result_plan.binds]:
        if any(p.is_relative_to(source) or source.is_relative_to(p) for p in storage):
            raise ValueError(
                f"Devcontainer mount {str(source)!r} overlaps Podman's storage or "
                "configuration."
            )
        # A read-only bind does not stop a connection to a socket inside it.
        if any(source.is_relative_to(p) for p in sockets):
            raise ValueError(
                f"Devcontainer mount {str(source)!r} exposes sockets that control "
                "your host session or other t3-pod sessions."
            )
        if source.is_relative_to(STATE.resolve()) or any(
            Path(p).resolve().is_relative_to(source) for p in private
        ):
            raise ValueError(
                f"Devcontainer mount {str(source)!r} contains your home, "
                "terminal-config, t3-pod state or runtime folder, even read-only. "
                "Move the project into a folder of its own, or mount narrower "
                "folders with --mount."
            )
        if writable and any(p.is_relative_to(source) for p in guarded):
            raise ValueError(
                f"Writable devcontainer mount {str(source)!r} contains the t3-pod "
                "installation, its configuration or state. Move the project or "
                "install t3-pod elsewhere."
            )
    return result_plan


def running(workspace: "Workspace") -> Plan:
    """Enough of the running session's plan to exec into its container.

    The session's wrapper folder still holds the CLI, the override
    configuration and the validated container ID.
    """
    folder = workspace.state / "devcontainer"
    project = workspace.project
    return Plan(
        project,
        workspace.name,
        workspace.state,
        {},
        (project, "", True),
        "",
        folder=folder,
        command=[node(), str(folder / "devcontainer.js")],
    )
