"""One read-only view of everything a project's workspace can reach.

A running session is read from its live brokers and the container's real
mounts. Without one, this shows what the next launch would use.
"""

import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from . import control, devcontainer, hardening, relay
from .github import active_profiles, auto_readonly
from .proxy import destination
from .runtime import (
    PROVIDER_FILES,
    TERMINAL_CONFIG,
    folder_mounts,
    locked,
    podman,
    pods,
    provider_sources,
)
from .settings import DENIED, https, resolve_launch
from .terminal import display, display_path, style

if TYPE_CHECKING:
    from .runtime import Workspace

# Each label with its values. No values print as "none".
Rows = list[tuple[str, list[str]]]


def show(workspace: "Workspace", stream: TextIO) -> None:
    rows = live(workspace) if workspace.running() else planned(workspace)
    top: Rows = [("Project", [display_path(workspace.project)])]
    if pod := workspace.pod():
        top.insert(0, ("Pod", [describe(pod)]))
    for label, values in [*top, *rows]:
        for i, value in enumerate(values or ["none"]):
            print(style(f"{'' if i else label:<14}", stream) + value, file=stream)


def describe(pod: dict[str, Any]) -> str:
    """A pod's name, mode, launch folder and any writable parent."""
    details = [pod["mode"]] if "mode" in pod else []
    details.append(f"launched from {display_path(Path(pod['project']))}")
    if pod.get("writable_parent"):
        details.append(f"writable parent {display_path(Path(pod['root']))}")
    return f"{pod['name']} ({', '.join(details)})"


def show_pods(stream: TextIO) -> None:
    """Every named pod: whether it runs, its mode, folders and GitHub grants."""
    rows = [("NAME", "STATE", "MODE", "LAUNCH FOLDER", "MOUNTED ROOT", "GITHUB")]
    for pod in sorted(pods(), key=lambda p: p["name"]):
        state: Path = pod["state"]
        running = locked(state)
        grants: list[str] = []
        record = state / "container"
        if running and record.exists():
            grants = active_profiles(state / record.read_text().strip())
        root = display_path(Path(pod.get("root", pod["project"])))
        if pod.get("writable_parent"):
            root += " (writable)"
        rows.append(
            (
                pod["name"],
                "running" if running else "stopped",
                pod.get("mode", "-"),
                display_path(Path(pod["project"])),
                root,
                ", ".join(grants) or "-",
            )
        )
    if len(rows) == 1:
        print("No pods yet. A launch names its pod.", file=stream)
        return
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        line = "  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True))
        print(line.rstrip(), file=stream)


def network(
    rules: list[str], grants: list[str], forwards: list[str], tailnet: list[str]
) -> Rows:
    """Network rows. A grant is HOST[:PORTS], then any note after a space."""
    outbound: list[str] = []
    ports: list[str] = []
    for value in forwards:
        pod, host = relay.mapping(value)
        ports.append(
            f"Pod {relay.LOCAL}:{pod} -> host {relay.LOCAL}:{host} (all host users)"
        )
    for text in grants:
        host, limits = relay.split(text.partition(" ")[0])
        if host == relay.LOCAL:
            ports.append(f"Host {text} -> pod {text}")
        else:
            outbound.append(text if limits else f"{text} on all ports")
    rows: Rows = [("HTTPS", rules), ("TCP", outbound), ("Port forwards", ports)]
    if tailnet:
        # The broker refuses every peer while no HTTPS destination is allowed.
        blocked = " (blocked: all HTTPS denied)" if rules == [DENIED] else ""
        rows.append(("Tailnet", [peer + blocked for peer in tailnet]))
    return rows


def profile(strict: bool) -> str:
    if strict:
        return "Strict (uid 1000, read-only system, no capabilities)"
    return "Default (root with six capabilities, writable system)"


def bound(source: Path, target: str) -> str:
    if source == Path("/dev/null"):
        return f"{display(target)} (hidden)"
    return f"{display_path(source)} -> {display(target)}"


def mounts(info: dict[str, Any], name: str) -> Rows:
    """The container's mounts. t3-pod's own are known by their source, as a
    devcontainer can choose any target."""
    found = sorted(hardening.mounts(info), key=lambda m: m["Destination"])
    bridge = next(Path(m["Source"]) for m in found if m["Destination"] == "/egress")
    threads = (f"{name}-threads", f"{name}-devcontainer-threads")
    shared: dict[bool, list[str]] = {True: [], False: []}
    own: dict[bool, list[str]] = {True: [], False: []}
    for mount in found:
        kind, target, rw = mount["Type"], mount["Destination"], mount["RW"]
        if (
            kind == "image"
            or (kind == "volume" and mount["Name"] in threads)
            or (kind == "bind" and Path(mount["Source"]).is_relative_to(bridge))
        ):
            own[rw].append(display(target))
        elif kind == "bind":
            shared[rw].append(bound(Path(mount["Source"]), target))
        else:
            source = display(mount.get("Name") or mount["Source"])
            shared[rw].append(f"{kind} {source} -> {display(target)}")
    internal = [
        f"{', '.join(own[rw])} ({mode})"
        for rw, mode in ((False, "read-only"), (True, "read/write"))
        if own[rw]
    ]
    return [
        ("Read/write", shared[True]),
        ("Read-only", shared[False]),
        ("t3-pod's own", ["; ".join(internal)]),
    ]


def live(workspace: "Workspace") -> Rows:
    """What is in force now, never the saved options."""

    def listed(command: str) -> list[str]:
        shown = relay.request(folder, command).partition(": ")[2]
        return [] if shown == "none" else shown.split("; ")

    try:
        cid = workspace.current()
        folder = workspace.state / cid
        info = json.loads(podman(*hardening.QUIET, "container", "inspect", cid))[0]
        rules = control.command(folder, "list", [])
        peers = folder / "tailnet"
        tailnet = peers.read_text().splitlines() if peers.exists() else []
        grants, forwards = listed("list"), listed("forward")
        gitlab = control.command(folder, "gitlab", ["list"])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise ValueError(
            f"Cannot read the session, which may be starting or stopping: {error}"
        ) from error
    image = "Dedicated t3-pod image"
    if (folder / "devcontainer").exists():
        file = workspace.project / devcontainer.CONFIG
        image = f"Devcontainer {display_path(file)}"
    # Whether the token is shared is in the keyring, beside the token.
    note = "agents can copy the token if you chose to share it"
    if not destination("api.github.com:443", rules):
        note = "HTTPS rules block api.github.com"
    github = [
        f"readonly ({note})" if name == "readonly" else name
        for name in active_profiles(folder)
    ]
    return [
        ("Session", ["Running. This is the access in force now."]),
        ("Image", [image]),
        ("Profile", [profile(info["HostConfig"]["ReadonlyRootfs"])]),
        *network(https(rules), grants, forwards, tailnet),
        *mounts(info, workspace.name),
        ("GitHub", github),
        ("GitLab", sorted(gitlab or ())),
    ]


def planned(workspace: "Workspace") -> Rows:
    """What the next plain launch would use, without resolving or asking."""
    options = resolve_launch(object(), workspace)
    origin = "saved options" if options.saved else "no saved options"
    file = devcontainer.config_file(workspace.project)
    # A launch suggests the devcontainer when it has to ask.
    dev = file is not None and options.devcontainer is not False
    image = "Dedicated t3-pod image"
    if file and dev:
        image = f"Devcontainer {display_path(file)}"
        if options.devcontainer is None:
            image += ", or the dedicated image: asked at launch"

    grants: list[str] = []
    for text in options.allow_ip:
        named = not relay.is_address(relay.split(text)[0])
        grants.append(f"{text} (resolved at launch)" if named else text)

    project = display_path(workspace.project)
    target = "path set by devcontainer.json" if dev else workspace.folder
    writable = [f"{project} -> {display(target)}"]
    readonly: list[str] = []
    for paths, binds in ((options.mount_rw, writable), (options.mount, readonly)):
        for path in map(Path, paths):
            binds.append(bound(path, f"/mnt/{path.name}"))
    folder, env_file = provider_sources(options)
    home = devcontainer.HOME if dev and options.strict else "/root"
    if folder:
        writable += [bound(folder / name, f"{home}/{name}") for name in PROVIDER_FILES]
    either = dev and options.devcontainer is None
    if either or not dev:
        for source, path, rw in folder_mounts(folder, env_file):
            row = bound(source, path) + (" (dedicated image only)" if either else "")
            (writable if rw else readonly).append(row)
    if dev:
        # Only a launch can tell whether the project mounts terminal-config.
        if folder:
            writable.append(
                f"{display_path(folder)} (if the devcontainer mounts terminal-config; "
                "shell settings read-only)"
            )
        if env_file:
            row = bound(env_file, f"{TERMINAL_CONFIG}/.env")
            readonly.append(row + (" (devcontainer only)" if either else ""))
        if options.writable_parent:
            writable.append("Any parent workspace the devcontainer mounts")
        for binds in (writable, readonly):
            binds.append("Any devcontainer.json mounts: known only at launch")

    github = ["readonly, if saved in the keyring"] if auto_readonly(options) else []
    if not options.no_gh_auth:
        github += [
            f"{name} (asked at launch)"
            for name in options.gh_auth
            if name != "readonly"
        ]
    return [
        ("Session", ["Not running"]),
        ("Next launch", [f"Would use the following ({origin}, plus host defaults)"]),
        ("Image", [image]),
        ("Profile", [profile(options.strict)]),
        *network(https(options.allow), grants, options.forward, options.tailnet),
        ("Read/write", writable),
        ("Read-only", readonly),
        ("t3-pod's own", ["Broker sockets, tools and T3 threads: added at launch"]),
        ("GitHub", github),
        ("GitLab", ["none (granted only to a running session)"]),
    ]
