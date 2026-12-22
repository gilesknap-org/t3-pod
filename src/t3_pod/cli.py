"""Host command for a dedicated local T3 workspace."""

import argparse
import contextlib
import dataclasses
import io
import os
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NoReturn

from . import __version__, control, devcontainer, engine, gitlab, links, relay, window
from .appearance import script as appearance_script
from .endpoint import Endpoint
from .github import auto_readonly, grant_options, manage, manage_profiles, proposed
from .github import grant as grant_profiles
from .pairing import browser_url
from .proxy import destination, parse_allowed
from .runtime import (
    IMAGE,
    TERMINAL_CONFIG,
    VERSION_LABEL,
    Workspace,
    extra_mounts,
    pod_project,
    podman,
    provider_sources,
    workspace_image,
)
from .settings import LaunchOptions, confirm, hosts, https, keep, resolve_launch
from .settings import access as access_summary
from .status import show as show_status
from .status import show_pods
from .terminal import ask, detail, display_path, report_error, report_ready, style


def open_window(workspace: Workspace, ready: Callable[[], None] | None = None) -> int:
    cid = workspace.current()
    log = None
    if (workspace.state / cid / "devcontainer").exists():
        log = workspace.state / "t3.log"
    endpoint = Endpoint(cid)
    profile = workspace.state / "browser"
    profile.mkdir(mode=0o700, exist_ok=True)
    if window.window_open(profile):
        raise ValueError("Window already open")
    browser = window.find_browser(os.environ)
    if not browser:
        raise ValueError(
            "Install Chrome or Chromium, or use t3-pod shell. See "
            "https://diamondlightsource.github.io/t3-pod/main/how-to/install-browser.html"
        )
    appearance = appearance_script(workspace.project)
    window.check()
    window.restrict(profile)
    more = window.x_display(os.environ)
    path = workspace.state / cid / "tailnet"
    grants = path.read_text().splitlines() if path.exists() else []
    ports = (n for n in range(7443, 65536) if n not in more)
    peers = {grant: next(ports) for grant in grants}
    for grant, number in peers.items():
        more[number] = window.to_peer(workspace.bridge / "proxy", grant)
    needs_script = bool(appearance or peers)
    installed = threading.Event()

    def connect():
        if not installed.wait(30):
            raise ConnectionRefusedError
        return endpoint.connect()

    route = connect if needs_script else endpoint.connect
    with window.Confined(3773, route, more) as confined:
        command = window.browser_command(browser, profile, 3773, tailnet=peers)
        url = browser_url(endpoint, profile, log)
        if needs_script:
            # Chrome may start --app before CDP attaches. Force a cache miss so
            # even the first document waits for the script on the private pipe.
            base, sep, fragment = url.partition("#")
            url = f"{base}?t3-pod-launch={secrets.token_hex(12)}{sep}{fragment}"
        command[-1] = "--app=" + url

        # Let Confined.run reap Chrome and its process group on termination.
        def terminate(_signum: int, _frame: object) -> None:
            raise SystemExit(0)

        if ready is None:
            signal.signal(signal.SIGTERM, terminate)
            signal.signal(signal.SIGHUP, terminate)
        deadline = time.monotonic() + 30
        reason = None

        def ended() -> bool:
            nonlocal reason, ready
            reason = endpoint.ended()
            if needs_script and not installed.is_set() and not reason:
                if time.monotonic() >= deadline:
                    raise window.BrowserError("Timed out installing browser scripts")
                return False
            if ready and not reason:
                if window.window_open(profile):
                    ready()
                    ready = None
                elif time.monotonic() >= deadline:
                    raise window.BrowserError("Timed out waiting for the browser")
            return reason is not None

        control_pipe = links.configure(
            command, appearance, installed, online=bool(peers)
        )
        status = confined.run(command, quiet=True, until=ended, control=control_pipe)
    # Say why, or the window just vanishes.
    if reason:
        where = log or (None if endpoint.gone else f"podman logs {cid}")
        found = f". T3's log: {where}" if where else ""
        report_error(f"Window closed: {reason}{found}")
    elif status:
        report_error(f"The browser exited with status {status}")
    if ready:
        raise window.BrowserError("Browser exited before opening the window")
    return status


# Run in the pod by t3-pod claude, codex and exec. Their arguments follow.
PASSTHROUGH = ("claude", "codex", "exec")


def shell(project: str, dedicated: bool = False) -> list[str]:
    """bash with the user's settings and a [t3-pod <project>] prompt tag.
    In the dedicated image, zsh instead if the user has a zshrc."""
    tag = f"[t3-pod {project}]"
    rc = (
        f"__t3_pod_tag={shlex.quote(tag)}\n"
        "[ -f ~/.bashrc ] && . ~/.bashrc\n"
        "PS1='\\[\\e[0;37m\\]${__t3_pod_tag}\\[\\e[0m\\] '\"$PS1\"\n"
    )
    start = 'exec bash --rcfile <(printf %s "$1") -i'
    if not dedicated:
        return ["bash", "-c", start, "bash", rc]
    # The image's ~/.zshrc shows the tag.
    zsh = (
        f"if [ -f {TERMINAL_CONFIG}/zshrc ]; then "
        'SHELL=/usr/bin/zsh T3_POD_TAG="$2" exec zsh -i; fi; '
    )
    return ["bash", "-c", zsh + start, "bash", rc, tag]


def in_pod(workspace: Workspace, cid: str, command: list[str] | None) -> list[str]:
    """Run a command, or the tagged shell for None, in the validated
    container, in the project folder, as the profile's user with the
    devcontainer's environment."""
    name = workspace.pod_name
    # Written by the wrapper before the session records the container.
    checked = workspace.state / "devcontainer/checked"
    if workspace.devcontainer or (checked.exists() and checked.read_text() == cid):
        plan = workspace.devcontainer or devcontainer.running(workspace)
        return plan.exec(*(command or shell(name)))
    tty = ["-t"] if sys.stdin.isatty() else []
    command = command or shell(name, dedicated=True)
    return ["podman", "exec", "-i", *tty, cid, *command]


def attach(workspace: Workspace, command: list[str] | None) -> int:
    """Run a command in the running session from another terminal."""
    cid = workspace.current()
    with workspace.attached():
        return subprocess.call(in_pod(workspace, cid, command))


def release(workspace: Workspace) -> None:
    """Before the owner stops the session, warn about attached terminals."""
    count = workspace.terminals()
    if not count:
        return
    try:
        answer = ask(
            f"Stop now and disconnect {count} attached "
            f"terminal{'s' if count != 1 else ''}? [y/N] "
        )
    except EOFError:
        return
    if answer.lower() in ("y", "yes"):
        return
    print("Waiting for terminals to close. Press Ctrl-C to stop now.")
    while workspace.terminals():
        time.sleep(1)


@dataclasses.dataclass
class Prepared:
    """A launch that the user approved, ready for launch()."""

    options: LaunchOptions
    allowed: set[str] | None
    tcp: tuple[relay.Grant, ...]
    profile: Path | None
    env_file: Path | None
    mounts: tuple[tuple[Path, bool], ...]
    profiles: list[str]
    context: list[str]  # Approved summary lines derived at launch.


def prepare(workspace: Workspace, opts: object, yes: bool) -> Prepared | None:
    """Plan and validate each launch. Show access on first use, on change or
    by request. Review devcontainer host code separately. None if declined.

    ``opts`` is any object with the launch option attributes (see
    resolve_launch).
    """
    options = resolve_launch(opts, workspace)
    allowed = parse_allowed(options.allow)
    tcp = tuple(relay.parse(value) for value in options.allow_ip)
    workspace_image()  # Pull a missing release image before any prompt.
    workspace.strict = options.strict
    if devcontainer.config_file(workspace.project) is None and options.saved:
        options.devcontainer = None  # A saved choice for a removed config.
    if choose_devcontainer(workspace.project, options.devcontainer, yes):
        options.devcontainer = True
        workspace.devcontainer = devcontainer.plan(workspace, options.writable_parent)
    elif devcontainer.config_file(workspace.project) is not None:
        options.devcontainer = False  # Otherwise ask once there is one.
    dev = workspace.devcontainer
    root = dev.workspace[0] if dev else workspace.project
    workspace.named(
        getattr(opts, "name", None),
        mode="devcontainer" if dev else "dedicated",
        root=str(root),
        writable_parent=bool(dev and root != workspace.project and dev.workspace[2]),
    )
    if options.strict and workspace.kept():
        print(
            "WARNING: --strict removes this project's kept container and "
            "everything installed in it"
        )
    profile, env_file = provider_sources(options)
    requests = tuple(
        (Path(path), writable)
        for paths, writable in ((options.mount, False), (options.mount_rw, True))
        for path in paths
    )
    binds = extra_mounts(requests, root, profile, env_file)
    reviewed = dev and dev.approve(yes)
    context = [f"Provider profile {profile}" if profile else "Temporary provider homes"]
    if env_file:
        context.append(f"Environment file {env_file}")
    if dev:
        source, _, rw = dev.workspace
        mode = "read/write" if rw else "read-only"
        context.append(f"Devcontainer {dev.file}: workspace {source} {mode}")
        context += [
            f"Devcontainer mount {src} ({'read/write' if w else 'read-only'})"
            for src, _, w in dev.binds
        ]
    else:
        context.append("Dedicated image")
    folder = profile if not dev or dev.replaced else None
    if folder:
        context.append(f"Writable terminal-config folder {folder}")

    full = getattr(opts, "show_access", False)

    def show() -> None:
        kind = "Devcontainer" if dev else "Dedicated container"
        where = display_path(workspace.project)
        detail(f"{kind} in {where} (pod {workspace.pod_name})")
        if dev and not reviewed:
            dev.summary()
        if options.strict:
            detail("Strict mode: read-only system, no package installs.")
        if full:
            if not dev:
                detail("Agents can edit the project, including Git metadata.")
            if options.strict:
                detail("Container user: uid 1000, no capabilities.")
            else:
                detail("Container user: root with six capabilities.")
                detail(
                    "Installed packages and system changes persist between launches."
                )
        detail(f"HTTPS destinations: {hosts(options.allow)}")
        for target in options.tailnet:
            detail(f"Tailnet to {target} from the pod and window")
        if options.tailnet:
            detail("Anyone controlling the pod can use linked T3 environments.")
        for grant in tcp:
            ports = "" if grant.ports else " on all ports"
            detail(f"TCP to {grant}{ports}, connected from this host")
        for value in options.forward:
            pod, host = relay.mapping(value)
            detail(
                f"Pod 127.0.0.1:{pod} available to all host users on 127.0.0.1:{host}"
            )
        if profile:
            detail(f"Agent settings: Shared with host ({display_path(profile)})")
            if folder:
                detail(
                    "Agents can read and change files in that terminal-config folder."
                )
            if full:
                detail("Agents can read and change shared credentials and history.")
        else:
            end = "at exit" if options.strict else "when the container is recreated"
            detail(f"Agent settings: Not shared with host. Logins are lost {end}.")
            detail("Project files and T3 history persist.")
        for source, target, rw in binds:
            mode = "read/write" if rw else "read-only"
            detail(f"Mount {str(source)!r} -> {target!r} ({mode})")
        if env_file:
            print()
            detail(f"Note: Agents can read all values in {display_path(env_file)}.")

    if not confirm(
        workspace,
        options,
        access_summary(options, context),
        yes,
        show,
        show_access=full,
    ):
        return None
    profiles = proposed(options, auto_readonly(options), yes)
    mounts = tuple((src, rw) for src, _, rw in binds)
    return Prepared(options, allowed, tcp, profile, env_file, mounts, profiles, context)


def desktop_session(log: Path, run: Callable[[Callable[[], None]], int]) -> int:
    """Fork after approval, before any broker threads or container resources.
    Keep startup output on the terminal until the child signals readiness.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    read, write = os.pipe()
    pid = os.fork()
    if pid:
        os.close(write)
        try:
            if os.read(read, 1):
                report_ready("Run t3-pod stop to end the session.")
                return 0
        except BaseException:
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                # The child may not have created its own session yet.
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
            raise
        finally:
            os.close(read)
        os.waitpid(pid, 0)  # Startup failed. Wait for session cleanup.
        report_error("Desktop startup failed. Check the preceding messages.")
        return 1

    def ready() -> None:
        sys.stdout.flush()
        sys.stderr.flush()
        with open(os.devnull, "wb") as sink, log.open("wb") as errors:
            os.dup2(sink.fileno(), 1)
            os.dup2(errors.fileno(), 2)
        os.write(write, b"1")
        os.close(write)

    status = 1
    try:
        os.close(read)
        os.setsid()
        with open(os.devnull, "rb") as source:
            os.dup2(source.fileno(), 0)
        status = run(ready)
    except Exception as error:
        report_error(str(error))
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(status)


def launch(
    workspace: Workspace, prepared: Prepared, desktop: bool, command: list[str] | None
) -> int:
    if desktop:
        return desktop_session(
            workspace.state / "desktop.log",
            lambda ready: supervise(workspace, prepared, None, ready),
        )
    return supervise(workspace, prepared, command)


def supervise(
    workspace: Workspace,
    p: Prepared,
    command: list[str] | None,
    ready: Callable[[], None] | None = None,
) -> int:
    workspace.tailnet = p.options.tailnet
    with workspace.session(
        p.allowed, p.profile, p.env_file, p.mounts, p.tcp, tuple(p.options.forward)
    ) as (
        cid,
        broker,
        tcp,
    ):
        # Separate the grant results and readiness message from build output.
        print("\n")
        for name in p.profiles:
            try:
                grant_profiles(workspace.state / cid, [name])
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                report_error(
                    f"GitHub grant {name} not applied ({error}). Add a "
                    "missing profile with t3-pod gh-auth --add NAME."
                )
        if ready:
            endpoint = Endpoint(cid)
            status = open_window(workspace, ready)
            while workspace.terminals() or workspace.terminals("windows"):
                # A busy Podman is not evidence that an attachment is stale.
                state = endpoint.state()
                if state is not None and state != endpoint.started:
                    break
                time.sleep(1)
            return status
        where = " in the devcontainer" if workspace.devcontainer else ""
        if command:
            report_ready("The session stops when this command exits.", where)
        elif workspace.devcontainer:
            report_ready("Exit this shell to stop.", where)
        else:
            report_ready("Run verify-sandbox here. Exit this shell to stop.")
        status = subprocess.call(in_pod(workspace, cid, command))
        release(workspace)
        rules = broker.policy.rules
        live: dict[str, list[str] | None] = {
            "allow": None if rules is None else sorted(rules),
            "allow_ip": list(tcp.grants),
            "forward": [f"{pod}:{host}" for pod, host in tcp.forwards.copy()],
        }
        keep(workspace, p.options, live, p.context)
        return status


def stop(_signum: int, _frame: object) -> None:
    for number in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
    raise SystemExit(129)


def choose_devcontainer(project: Path, choice: bool | None, yes: bool) -> bool:
    """Offer the project's devcontainer unless a flag, saved choice or --yes
    decides."""
    if choice is False:
        return False
    if devcontainer.config_file(project) is None:
        if choice:
            raise ValueError(f"Missing {project / devcontainer.CONFIG}")
        return False
    if choice or yes:
        return True
    return ask(
        "Use this project's devcontainer instead of the dedicated image? [Y/n] "
    ).lower() in ("", "y", "yes")


def split(
    parser: argparse.ArgumentParser, args: list[str]
) -> tuple[list[str], list[str]]:
    """Split the arguments after the claude, codex or exec command, which pass
    through unchanged. A word that t3-pod parses as an option value, as in
    --project codex, is not the command."""
    for i, arg in enumerate(args):
        if arg not in PASSTHROUGH:
            continue
        try:
            with (
                contextlib.redirect_stderr(io.StringIO()),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                head = parser.parse_known_args(args[: i + 1])[0]
        except SystemExit:
            continue
        if head.command == arg:
            return args[: i + 1], args[i + 1 :]
    return args, []


def mount_path(value: str) -> Path:
    if not value:
        raise argparse.ArgumentTypeError("Specify a non-empty mount path")
    return Path(value)


COMMANDS = {
    "Launch": {
        "start": "Open T3 in this folder (default)",
        "claude": "Run Claude Code in the terminal",
        "codex": "Run Codex in the terminal",
        "shell": "Open a shell in the workspace",
        "exec": "Run a command, e.g. t3-pod exec -- git status",
    },
    "Workspace": {
        "window": "Open a window for a running session",
        "status": "Show all network access, mounts and grants",
        "list": "List every pod by name, with its folder and grants",
        "verify": "Check sandbox isolation and network access",
        "stop": "End the session",
        "reset": "Remove the container, saved options and Tailscale identity",
        "build": "Build the dedicated image locally",
    },
    "Access (use COMMAND --help for details)": {
        "https": "View or change HTTPS rules",
        "tcp": "Manage outbound TCP grants",
        "forward": "Publish a pod port on host loopback",
        "gh-auth": "Manage GitHub credentials and grants",
        "glab-auth": "Manage GitLab credentials and grants",
    },
}


# Commands for an existing pod, which warn when the folder picks one of several.
HOST = (
    "status",
    "window",
    "verify",
    "stop",
    "reset",
    "https",
    "tcp",
    "forward",
    "gh-auth",
    "glab-auth",
)


def shared(workspace: Workspace) -> None:
    """Name the other running pods that also mount the current folder."""
    own = workspace.pod()
    for other in workspace.neighbours():
        head = (
            f"Applying to pod {own['name']} ({own.get('mode', 'unknown')}). "
            if own
            else ""
        )
        print(
            f"{head}Pod {other['name']} ({other.get('mode', 'unknown')}) also mounts "
            f"this folder; use --pod {other['name']} for it.",
            file=sys.stderr,
        )


class LauncherParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        report_error(message)
        self.exit(2)


def main(args: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if args is None else args)
    auth = args[:1] == ["gh-auth"]
    parser = LauncherParser(description=__doc__, allow_abbrev=auth)
    rest: list[str] = []
    defaults: dict[str, object] = {}
    parser.add_argument("-v", "--version", action="version", version=__version__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--project",
        type=Path,
        help="trusted read/write folder (default: current directory)",
    )
    target.add_argument(
        "--pod", metavar="NAME", help="the named pod's folder (see t3-pod list)"
    )
    if args[:1] == ["https"]:
        parser.prog += " https"
        group = parser.add_mutually_exclusive_group()
        group.add_argument("--set", nargs="+", metavar="DOMAIN", help="replace rules")
        group.add_argument(
            "--remove", nargs="+", metavar="DOMAIN", help="remove exact rules"
        )
        group.add_argument(
            "--agents-only",
            dest="set",
            action="store_const",
            const=[
                "api.anthropic.com",
                "platform.claude.com",
                "chatgpt.com",
                "auth.openai.com",
            ],
            help="replace rules with signed-in Claude Code and Codex hosts",
        )
        group.add_argument("--deny-all", action="store_true")
        group.add_argument("--reset", action="store_true", help="restore launch rules")
        group.add_argument("--list", action="store_true", help="show rules (default)")
        opts = parser.parse_args(args[1:])
        opts.command = "https"
    elif args[:1] == ["forward"]:
        parser.prog += " forward"
        parser.set_defaults(command="forward")
        actions = parser.add_mutually_exclusive_group()
        actions.add_argument(
            "mapping",
            nargs="?",
            metavar="PORT[:HOSTPORT]",
            help="publish a pod port on host loopback (omit to list)",
        )
        actions.add_argument("--revoke", metavar="PORT[:HOSTPORT]")
        opts = parser.parse_args(args[1:])
    elif args[:1] == ["tcp"]:
        parser.prog += " tcp"
        parser.set_defaults(command="tcp")
        actions = parser.add_mutually_exclusive_group()
        actions.add_argument("--grant", metavar="HOST[:PORTS]")
        actions.add_argument("--revoke", metavar="HOST[:PORTS]")
        opts = parser.parse_args(args[1:])
    elif args[:1] == ["glab-auth"]:
        parser.prog += " glab-auth"
        gitlab.options(parser)
        opts = parser.parse_args(args[1:])
        opts.command = "glab-auth"
        if opts.internal_ip is not None and not opts.grant:
            parser.error("--internal-ip requires --grant")
        if opts.internal and not opts.grant:
            parser.error("--internal requires --grant")
    elif auth:
        parser.prog += " gh-auth"
        parser.set_defaults(command="gh-auth", allow=None)
        grant_options(parser)
        opts = parser.parse_args(args[1:])
        action = (
            opts.add
            or opts.saved
            or opts.delete is not None
            or opts.list
            or opts.clear
            or opts.remove is not None
        )
        if bool(opts.profiles) == bool(action):
            parser.error("provide profile names or one management action")
        if opts.grant and not (opts.profiles or opts.add):
            parser.error("--grant takes profile names or --add")
    else:
        parser.usage = "%(prog)s [OPTIONS] [COMMAND] [ARGS...]"
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "\n\n".join(
            style(title, sys.stdout)
            + "\n"
            + "\n".join(f"  {cmd:<12}{desc}" for cmd, desc in group.items())
            for title, group in COMMANDS.items()
        )
        parser.epilog = (
            "Put launch options before claude, codex or exec.\n"
            "Example: t3-pod --isolated claude"
        )
        parser.add_argument(
            "command",
            nargs="?",
            default="start",
            choices=[cmd for group in COMMANDS.values() for cmd in group],
            help=argparse.SUPPRESS,
        )
        network = parser.add_argument_group("Network at launch")
        network.add_argument(
            "--allow",
            nargs="+",
            metavar="DOMAIN",
            help="limit HTTPS to names, host:port or *.suffix rules",
        )
        network.add_argument(
            "--tailnet",
            action="append",
            default=[],
            metavar="HOST[:PORT]",
            help="allow NAME.TAILNET.ts.net (port 443 by default, repeatable)",
        )
        network.add_argument(
            "--forward",
            action="append",
            default=[],
            metavar="PORT[:HOSTPORT]",
            help="publish a pod port on host loopback (repeatable)",
        )
        network.add_argument(
            "--allow-ip",
            action="append",
            default=[],
            metavar="HOST[:PORTS]",
            help="TCP to IPv4, CIDR or hostname (repeatable). "
            "Separate ports with commas",
        )
        parser.add_argument(
            "-y",
            "--yes",
            action="store_true",
            help="approve prompts, including a devcontainer's unchanged host code",
        )
        parser.add_argument(
            "--show-access",
            action="store_true",
            help="show the full access summary even when unchanged",
        )
        parser.add_argument(
            "--no-gh-auth",
            action="store_true",
            help="skip all GitHub grants at startup",
        )
        container = parser.add_argument_group("Container and files")
        for flag, access in (("--mount", "read-only"), ("--mount-rw", "read/write")):
            container.add_argument(
                flag,
                action="append",
                default=[],
                type=mount_path,
                metavar="PATH",
                help=f"mount {access} at /mnt/<name> (repeatable)",
            )
        image = container.add_mutually_exclusive_group()
        image.add_argument(
            "--devcontainer",
            action="store_true",
            help="select the project devcontainer without asking",
        )
        container.add_argument(
            "--strict",
            action="store_true",
            help="run as uid 1000 with a read-only system and no capabilities or apt",
        )
        container.add_argument(
            "--name",
            metavar="NAME",
            help="name this folder's pod (default: the folder's name)",
        )
        container.add_argument(
            "--writable-parent",
            action="store_true",
            help="allow writes to the devcontainer parent workspace",
        )
        image.add_argument(
            "--dedicated",
            action="store_true",
            help="use the dedicated t3-pod image without asking",
        )
        provider = parser.add_argument_group("Provider settings")
        profiles = provider.add_mutually_exclusive_group()
        profiles.add_argument(
            "--isolated",
            action="store_true",
            help="use separate provider homes without terminal-config or its .env",
        )
        profiles.add_argument(
            "--config-profile",
            metavar="NAME",
            help="use a separate persistent provider profile",
        )
        env = provider.add_mutually_exclusive_group()
        env.add_argument(
            "--env-file",
            type=Path,
            metavar="PATH",
            help="mount PATH read-only instead of the profile .env",
        )
        env.add_argument(
            "--no-env-file", action="store_true", help="skip the optional profile .env"
        )
        defaults = vars(parser.parse_known_args([])[0])
        args, rest = split(parser, args)
        opts, extra = parser.parse_known_args(args)
        launching = ("start", "shell", *PASSTHROUGH)
        if opts.command == "exec":
            rest = rest[1:] if rest[:1] == ["--"] else rest
            if not rest:
                parser.error("usage: t3-pod exec -- COMMAND [ARGS...]")
        if opts.command in ("gh-auth", "glab-auth", "https", "tcp", "forward"):
            parser.error(f"put {opts.command} before --project")
        if extra:
            parser.error("unrecognized arguments: " + " ".join(extra))
        if (
            opts.isolated
            or opts.config_profile is not None
            or opts.no_env_file
            or opts.env_file is not None
        ) and opts.command not in launching:
            parser.error("provider options apply at launch only")
        if (opts.mount or opts.mount_rw) and opts.command not in launching:
            parser.error("mount options apply at launch only")
        if opts.writable_parent and opts.dedicated:
            parser.error("--writable-parent applies to devcontainers only")
        if opts.name is not None and opts.command not in launching:
            parser.error("--name applies only when starting a workspace")
        if opts.show_access and opts.command not in launching:
            parser.error("--show-access applies only when starting a workspace")
        if (
            opts.devcontainer or opts.strict or opts.dedicated or opts.writable_parent
        ) and opts.command not in launching:
            parser.error("image and profile options apply at launch only")
        if opts.tailnet and opts.command not in launching:
            parser.error("--tailnet applies only when starting a workspace")
        if opts.forward and opts.command not in launching:
            parser.error("--forward applies only when starting a workspace")
        if (opts.allow or opts.allow_ip) and opts.command not in launching:
            parser.error("--allow and --allow-ip apply only when starting a workspace")
    os.umask(0o077)
    try:
        picked = opts.project is None and opts.pod is None
        opts.project = pod_project(opts.pod) if opts.pod else opts.project or Path.cwd()
        if (
            auth
            and not opts.grant
            and (opts.saved or opts.add or opts.delete is not None)
        ):
            manage_profiles(opts)
            return 0
        if opts.command == "glab-auth" and gitlab.manage_profiles(opts):
            return 0
        if os.environ.get("CONTAINER_HOST") or os.environ.get("CONTAINER_CONNECTION"):
            parser.error("Use local Podman")
        # Removing access must not wait for, or fail with, Podman.
        ask_podman = opts.command not in ("tcp", "forward") or opts.revoke is None
        if (
            ask_podman
            and podman("info", "--format", "{{.Host.Security.Rootless}}") != "true"
        ):
            raise ValueError("Use rootless Podman")
        if auth and opts.add:
            manage_profiles(opts)
            opts.profiles = opts.add
        if opts.command == "build":
            subprocess.run(
                [
                    "podman",
                    "build",
                    "--target",
                    "runtime",
                    "--build-arg",
                    "IMAGE_DIR=.",
                    "--label",
                    f"{VERSION_LABEL}={__version__}",
                    "-t",
                    IMAGE,
                    str(Path(__file__).with_name("image")),
                ],
                check=True,
            )
            workspace_image()
            return 0
        if opts.command == "list":
            show_pods(sys.stdout)
            return 0
        if picked and opts.command in HOST:
            shared(Workspace(opts.project, create=False))
        if opts.command == "status":
            # Reading leaves no trace, even for a project never launched.
            show_status(Workspace(opts.project, create=False), sys.stdout)
            return 0
        workspace = Workspace(opts.project)
        if opts.command == "glab-auth":
            gitlab.manage(workspace.state / workspace.current(), opts)
            return 0
        if opts.command == "https":
            folder = workspace.state / workspace.current()
            if opts.set or opts.deny_all:
                rules = control.command(folder, "set", opts.set or [])
            elif opts.remove:
                rules = control.command(folder, "remove", opts.remove)
            else:
                rules = control.command(folder, "reset" if opts.reset else "list", [])
            print("\n".join(https(rules)))
            return 0
        if opts.command == "gh-auth":
            if opts.add and not workspace.record.exists():
                command = ["t3-pod", "gh-auth", "--grant", *opts.add]
                if opts.pod:
                    command[2:2] = ["--pod", opts.pod]
                elif opts.project.resolve() != Path.cwd().resolve():
                    command[2:2] = ["--project", str(opts.project)]
                print("Granting needs a running session:", shlex.join(command))
                return 0
            manage(workspace, workspace.current(), opts)
            return 0
        if opts.command == "reset":
            workspace.reset()
            print(
                f"Removed {workspace.name} and its saved launch options. Kept: "
                "T3 threads, devcontainer caches and provider profiles."
            )
            return 0
        if opts.command == "window":
            with workspace.attached("windows"):
                return open_window(workspace)
        if opts.command == "stop":
            podman("stop", "-t", "5", workspace.current())
            return 0
        if opts.command == "forward":
            command = "forward"
            value = opts.mapping if opts.revoke is None else opts.revoke
            if value is not None:
                relay.mapping(value)
                command = (
                    "unforward " if opts.revoke is not None else "forward "
                ) + value
            cid = workspace.current(ask_podman)
            print(relay.request(workspace.state / cid, command))
            return 0
        if opts.command in ("tcp", "verify"):
            cid = workspace.current(ask_podman)
            command = "list"
            if opts.command == "tcp":
                if opts.grant is not None:
                    relay.key(opts.grant)
                    command = "grant " + opts.grant
                elif opts.revoke is not None:
                    relay.key(opts.revoke)
                    command = "revoke " + opts.revoke
            print(relay.request(workspace.state / cid, command), flush=True)
            if opts.command == "tcp":
                return 0
            rules = control.command(workspace.state / cid, "list", [])
            pypi = "allow" if destination("pypi.org:443", rules) else "deny"
            return subprocess.call(
                [
                    "podman",
                    "exec",
                    "--env",
                    f"T3_POD_PYPI={pypi}",
                    cid,
                    *engine.VERIFY,
                ]
            )
        argv = {
            "claude": ["claude", *rest],
            "codex": ["codex", *rest],
            "exec": rest,
        }.get(opts.command)
        if workspace.running():
            if opts.command == "start":
                raise ValueError("Session running. Use shell, window, verify or stop.")
            changed = [
                key
                for key, value in vars(opts).items()
                if key not in ("command", "project", "pod", "yes")
                and value != defaults[key]
            ]
            if changed:
                parser.error("a session is running: launch options apply when starting")
            if picked:
                shared(workspace)
            return attach(workspace, argv)
        prepared = prepare(workspace, opts, opts.yes)
        if prepared is None:
            return 1
        # A foreground owner must unwind its session on terminal close.
        for number in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(number, stop)
        return launch(workspace, prepared, opts.command == "start", argv)
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        window.BrowserError,
    ) as error:
        report_error(str(error))
        return 1
    except EOFError:
        report_error("No answer received. Run again in an interactive terminal.")
        return 1
    except KeyboardInterrupt:
        return 130
