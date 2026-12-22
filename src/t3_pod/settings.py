"""Launch options remembered per project, and host-wide defaults.

A project's last launch options live in its host state folder, out of the
agent's reach. A launch without launch options reuses them; any launch
option replaces them all. ``~/.config/t3-pod/config.toml`` adds list options
to every launch.
"""

import dataclasses
import fcntl
import json
import sys
import tomllib
from collections.abc import Callable, Collection
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, cast

from . import relay
from .proxy import parse_allowed, valid_host, valid_port
from .terminal import ask, detail, display, heading

if TYPE_CHECKING:
    from .runtime import Workspace

# Host-wide defaults are lists, added to each launch's own.
DEFAULTS = ("allow", "allow_ip", "mount", "mount_rw", "gh_auth")
# What a session can change.
GRANTS = {"allow": "HTTPS host", "allow_ip": "TCP grant", "forward": "pod forward"}
RECORD = "options.json"


@dataclasses.dataclass
class LaunchOptions:
    allow: list[str] | None = None
    tailnet: list[str] = dataclasses.field(default_factory=list[str])
    allow_ip: list[str] = dataclasses.field(default_factory=list[str])
    forward: list[str] = dataclasses.field(default_factory=list[str])
    mount: list[str] = dataclasses.field(default_factory=list[str])
    mount_rw: list[str] = dataclasses.field(default_factory=list[str])
    gh_auth: list[str] = dataclasses.field(default_factory=list[str])
    devcontainer: bool | None = None  # None asks when there is a config
    strict: bool = False
    writable_parent: bool = False
    isolated: bool = False
    config_profile: str | None = None
    env_file: str | None = None
    no_env_file: bool = False
    no_gh_auth: bool = False
    # Whether these came from the saved options, and the project's own
    # options without the host-wide defaults: what a launch saves.
    global_profiles: list[str] = dataclasses.field(
        default_factory=list[str], compare=False
    )
    saved: bool = dataclasses.field(default=False, compare=False)
    own: Optional["LaunchOptions"] = dataclasses.field(default=None, compare=False)


NAMES = [f.name for f in dataclasses.fields(LaunchOptions) if f.compare]


def config_path() -> Path:
    return Path.home() / ".config/t3-pod/config.toml"


def from_flags(opts: object) -> LaunchOptions:
    values: dict[str, Any] = {}
    for name in NAMES:
        value: Any = getattr(opts, name, None)
        if isinstance(value, list):
            value = [str(v) for v in cast(list[object], value)]
        if value not in (None, False, []):
            values[name] = str(value) if isinstance(value, Path) else value
    if getattr(opts, "dedicated", False):
        values["devcontainer"] = False
    return LaunchOptions(**values)


def normalize(options: LaunchOptions) -> LaunchOptions:
    def paths(values: list[str]) -> list[str]:
        return list(dict.fromkeys(str(Path(v).expanduser().absolute()) for v in values))

    allow = parse_allowed(options.allow)
    tailnet: set[str] = set()
    for value in options.tailnet:
        host, sep, port = value.lower().partition(":")
        if not sep:
            port = "443"
        if not (
            value.isascii()
            and valid_host(host)
            and host.endswith(".ts.net")
            and host.count(".") == 3
        ):
            raise ValueError(
                f"Expected a full Tailscale name (NAME.TAILNET.ts.net): {value!r}"
            )
        if not valid_port(port):
            raise ValueError(
                f"Invalid Tailscale port in {value!r} (22 and 23 are blocked)"
            )
        tailnet.add(f"{host}:{port}")
    env = options.env_file
    return dataclasses.replace(
        options,
        allow=None if allow is None else sorted(allow),
        tailnet=sorted(tailnet),
        allow_ip=list(dict.fromkeys(map(relay.key, options.allow_ip))),
        forward=list(
            dict.fromkeys(
                f"{pod}:{host}" for pod, host in map(relay.mapping, options.forward)
            )
        ),
        mount=paths(options.mount),
        mount_rw=paths(options.mount_rw),
        gh_auth=list(dict.fromkeys(options.gh_auth)),
        env_file=None if env is None else paths([env])[0],
    )


def defaults() -> LaunchOptions:
    """The host-wide defaults, as options to merge into each launch."""
    path = config_path()
    if not path.exists():
        return LaunchOptions()
    values: dict[str, Any] = {}
    for key, value in tomllib.loads(path.read_text()).items():
        name = key.replace("-", "_")
        if (
            name not in DEFAULTS
            or not isinstance(value, list)
            or not all(isinstance(v, str) for v in cast(list[object], value))
        ):
            keys = ", ".join(k.replace("_", "-") for k in DEFAULTS)
            raise ValueError(f"{path}: expected string lists for {keys}, not {key!r}")
        values[name] = cast(list[str], value)
    return normalize(LaunchOptions(**values))


def merge(own: LaunchOptions, base: LaunchOptions) -> LaunchOptions:
    merged = dataclasses.replace(own)
    for name in DEFAULTS:
        if extra := getattr(base, name):
            setattr(merged, name, [*extra, *(getattr(own, name) or [])])
    return normalize(merged)


def load(workspace: "Workspace") -> dict[str, Any] | None:
    """The saved record, or None. A damaged one is ignored with a warning."""
    path = workspace.state / RECORD
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text())
        options = LaunchOptions(**record["options"])
        normalize(options)
        if not isinstance(record["approved"], list) or not all(
            isinstance(line, str) for line in record["approved"]
        ):
            raise TypeError
        return record
    except (ValueError, TypeError, KeyError, AttributeError):
        print(f"t3-pod: ignoring unreadable {path}", file=sys.stderr)
        return None


def save(workspace: "Workspace", own: LaunchOptions, approved: list[str]) -> None:
    options = {name: getattr(own, name) for name in NAMES}
    record = {"options": options, "approved": approved}
    path = workspace.state / RECORD
    new = path.with_suffix(".new")
    new.write_text(json.dumps(record))
    new.replace(path)


def resolve_launch(opts: object, workspace: "Workspace") -> LaunchOptions:
    """The launch options in ``opts``, or without any the project's saved
    options, plus the host-wide defaults.

    ``opts`` is any object with the launch option attributes, named as the
    argparse destinations (``allow``, ``allow_ip``, ``mount``, ``dedicated``
    and so on); missing ones count as not given.
    """
    given = from_flags(opts)
    record = load(workspace)
    saved = given == LaunchOptions() and record is not None
    if saved and record:
        given = LaunchOptions(**record["options"])
    if record:
        # Project associations survive replacement of the launch flags.
        given.gh_auth = record["options"].get("gh_auth", [])
    own = normalize(given)
    base = defaults()
    options = merge(own, base)
    options.global_profiles = base.gh_auth
    options.saved = saved
    options.own = own
    return options


OPEN = "Fully open: any public host on port 443"
DENIED = "All destinations denied"
# Saved approvals compare these lines, so their text stays as first stored.
STORED = {
    "HTTPS destinations: public IPv4 hosts": f"HTTPS destinations: {OPEN}",
    "HTTPS destinations: none": f"HTTPS destinations: {DENIED}",
    "Temporary provider homes": "Separate provider homes",
}


def https(rules: Collection[str] | None) -> list[str]:
    """The HTTPS policy as every command words it, one line per rule."""
    return [OPEN] if rules is None else sorted(rules) or [DENIED]


def hosts(allow: list[str] | None) -> str:
    return ", ".join(https(allow))


def access(options: LaunchOptions, context: list[str]) -> list[str]:
    """What exposes data or widens access, approved once per change.

    ``context`` has the lines the launch derived from the options, such as
    the provider profile and the devcontainer's workspace mount.
    """
    allow = options.allow
    stored = "public IPv4 hosts" if allow is None else ", ".join(allow) or "none"
    lines = [
        f"HTTPS destinations: {stored}",
        "Strict" if options.strict else "Root with a kept writable system",
        *context,
    ]
    lines += [f"Tailnet to {grant}" for grant in options.tailnet]
    lines += [f"TCP to {value}" for value in options.allow_ip]
    lines += [f"Pod forward {value}" for value in options.forward]
    lines += [f"Read-only mount {value!r}" for value in options.mount]
    lines += [f"Writable mount {value!r}" for value in options.mount_rw]
    return lines


def approval_key(lines: list[str]) -> list[str]:
    # Independent grants and non-overlapping extra mounts can be reordered.
    # Preserve the order of devcontainer mounts and other launch context.
    independent = ("TCP to ", "Pod forward ", "Read-only mount ", "Writable mount ")
    return [line for line in lines if not line.startswith(independent)] + sorted(
        line for line in lines if line.startswith(independent)
    )


def confirm(
    workspace: "Workspace",
    options: LaunchOptions,
    summary: list[str],
    yes: bool,
    show: Callable[[], None],
    *,
    show_access: bool = False,
) -> bool:
    """Ask unless approved, or the access is as last approved, then save
    the options and record them, with the devcontainer answer, as
    ``options.own``."""
    record = load(workspace) or {}
    previous = record.get("approved", [])
    changed = approval_key(previous) != approval_key(summary)
    if changed or show_access:
        if previous and changed:
            if sorted(previous) == sorted(summary):
                heading("Access order changed")
            else:
                heading("Access changed")
            for line in previous:
                if line not in summary:
                    detail(f"Removed: {display(STORED.get(line, line))}")
            for line in summary:
                if line not in previous:
                    detail(f"Added: {display(STORED.get(line, line))}")
        elif changed and not yes:
            heading("Start workspace")
        show()
    if changed and not yes:
        if previous:
            prompt = "Apply and remember these changes?"
        else:
            prompt = "Start and remember these settings?"
        if ask(f"{prompt} [y/N] ", grouped=True).lower() not in ("y", "yes"):
            return False
    # Remember the devcontainer answer too.
    own = dataclasses.replace(options.own or options, devcontainer=options.devcontainer)
    options.own = own
    save_launch(workspace, own, summary)
    return True


def save_launch(workspace: "Workspace", own: LaunchOptions, summary: list[str]):
    # A host grant may have changed since the launch or the save prompt.
    with (workspace.state / "options.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if record := load(workspace):
            own = dataclasses.replace(own, gh_auth=record["options"].get("gh_auth", []))
        save(workspace, own, summary)


def keep(
    workspace: "Workspace",
    options: LaunchOptions,
    live: dict[str, list[str] | None],
    context: list[str],
) -> None:
    """Offer to save grants changed during the session for the next launch.

    Only HTTPS rules, TCP grants and port forwards are saved here.
    """
    changes: list[str] = []
    for name, label in GRANTS.items():
        before, after = getattr(options, name), live[name]
        denied = name == "allow" and not (before and after)
        if before is None or after is None or denied:
            if before != after:
                changes.append(f"HTTPS destinations: {hosts(before)} -> {hosts(after)}")
            continue
        changes += [f"Added {label} {v}" for v in sorted(set(after) - set(before))]
        changes += [f"Removed {label} {v}" for v in sorted(set(before) - set(after))]
    if not changes or not sys.stdin.isatty():
        return
    base = defaults()
    own = dataclasses.replace(options.own or options)
    for name in GRANTS:
        value = live[name]
        extra: list[str] = getattr(base, name) or []
        # The host-wide defaults are added again at each launch.
        setattr(own, name, value and [v for v in value if v not in extra])
    own = normalize(own)
    heading("Grants changed during this session")
    for change in changes:
        detail(display(change))
    if ask("Keep these for next time? [y/N] ", grouped=True).lower() in ("y", "yes"):
        save_launch(workspace, own, access(merge(own, base), context))
