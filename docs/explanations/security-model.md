# Security model and limits

Treat the mounted folder, Git metadata,
terminals, T3 state and shared provider files as accessible to the agent.
By default this includes credentials, history, settings and everything else
in `~/.config/terminal-config`. Do not use it to isolate untrusted code on a
sensitive workstation.

## Agent permissions

New threads default to **Auto**. Existing threads may retain their original
mode. T3, Claude and Codex run as root by default and as UID and GID 1000
with `--strict`. Both are your host account: root in the default rootless
mapping, and uid 1000 through keep-id. See [Profiles](#profiles).

Codex Auto applies its own workspace sandbox to shell commands. It can
block sockets before they reach the proxy. In that context the verifier
checks the inner sandbox and reports which outer tests were omitted.
Use `t3-pod verify` on the host to run the full container checks.

## Profiles

The dedicated image and devcontainers share two profiles. Both keep the
network boundary below, `no-new-privileges`, seccomp, private IPC and PID
namespaces, no devices and no `SYS_ADMIN`, so neither can mount, use the
network directly or trace host processes. Escaping either container lands
as your unprivileged host user.

| | Default | `--strict` | claude-sandbox outer container |
| --- | --- | --- | --- |
| User | root = your account | uid 1000 = your account | root = your account |
| Capabilities | `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID SETFCAP` | none | Podman defaults |
| Root filesystem | writable | read-only | writable |
| Container | kept between launches | removed at exit | kept until recreated |
| `apt install` | yes, through the broker | no | yes |
| Codex sandbox | works (needs `SETFCAP`) | works | n/a |
| Tunnel device, unmasked `/proc` | no | no | yes |

What the default profile gives up compared with `--strict`:

- **A read-only system.** A compromised turn can replace binaries and
  configuration in the container, and the change lasts until the container
  is recreated or reset, not only for the session.
- **No capabilities.** Inside the container the agent holds root-equivalent
  file access (it can read, write and change the owner of any file there).
  It gains no mount, network, ptrace or device access.
- **A trustworthy verification.** The agent can change the system that
  `t3-pod verify` runs in (for example `/etc/ld.so.preload`), so in the
  default profile verification checks the configuration, not an adversary.
  Only a `--strict` verification can be trusted against a malicious agent.

The dedicated image uses your host's own Podman seccomp profile with one
change: it always allows `chroot`. The sandbox of T3's preview browser calls
`chroot` in its own user namespace, and Podman otherwise ties the call to
`SYS_CHROOT`, which neither profile has. The kernel still checks for that
capability in the caller's own user namespace, so `chroot` gives a process
nothing in the container itself. The launcher writes the profile outside the
pod, recreates a kept container if the rules have changed and refuses one
that names another profile. Devcontainers keep Podman's unmodified profile.

T3 starts Chrome with its sandbox on, as uid 1000. In the default profile
that is a separate account without capabilities, which cannot enter `/root`.
The provider files and your terminal-config folder are mounted inside it.
Under `--strict` it is T3's own account, so a page that escaped Chrome's
sandbox could read the provider logins. Pages can connect to the pod's
loopback ports. These include T3's server, which gives its version details
without a login, any server you run there and host services opened to the
pod with `t3-pod tcp --grant`. The GitHub and GitLab brokers refuse requests
that come from a browser.

**Don't log in to anything in the preview browser.** Agents can read its
cookies in both profiles, although T3's browser-control tools for agents are
locked off.
Where its data, including any logins, is kept depends on the profile:

- **Default:** in the container, under `/var/lib/t3-browser`. It survives
  stopping and starting, and is lost when the container is recreated or reset.
- **`--strict`:** in T3's own data volume. It survives recreation and
  `t3-pod reset`.

In the default profile T3 cannot force-stop a Chrome that hangs. Restart the
session instead.

`SETFCAP` lets root write file capabilities. With `no-new-privileges` they
cannot raise privileges in the pod, and the host ignores them. Another of
your rootless containers that mounts the same folder without
`no-new-privileges` could honour them, but a setuid file in a writable mount
already reaches that far in either profile.

## Agent writes now, something trusted runs later

The class of risk that no profile closes: the agent writes a file now, and
something you trust runs it later. Some of these run on the host:

- Git hooks and configuration in the project's `.git`;
- `.pre-commit-config.yaml`, `tox.ini`, `noxfile.py`, `Makefile` and
  `pyproject.toml` build hooks;
- the virtual environment and its entry points (`.venv`);
- CI workflow files, once pushed;
- shared shell history and other files in the terminal-config folder (see
  [below](#access-and-persistence));
- `.vscode` tasks, launch configurations and settings, and `.devcontainer`
  files, which VS Code runs on the host.

Review changes to these before running anything from the project outside
t3-pod. The kept container is a contained instance of the same pattern: a
change the agent makes to the system runs again in the next session, but
only inside the same sandbox. `t3-pod reset`, the automatic recreation
when the t3-pod version, image or launch options change, and `--strict`
limit how long such a change lasts.

## Access and persistence

- The agent can write the project at `/workspaces/<folder name>`. Review
  scripts, Git hooks and configuration before running anything from it on
  the host (see [above](#agent-writes-now-something-trusted-runs-later)).
- As in VS Code, projects in folders of the same name share T3 thread and
  provider history paths, so the agent may resume history from a same-named
  clone of another repository.
- Only your global Git `user.name` and `user.email` are passed in; the
  host Git configuration is not mounted.
- The project path selects the T3 volume and private browser profile.
  Moving a project changes its identity. Reusing a path reuses its state.
  T3 worktrees live in the volume. Avoid pruning them from the host.
- The root filesystem is writable by default and read-only with
  `--strict`. In a project with a devcontainer the launcher offers it (see
  [below](#project-devcontainers)); otherwise it uses the dedicated image. It
  imports no SSH agent.
- Provider files are shared through a profile. See
  [](../how-to/provider-profiles.md) for what is mounted and who must be
  trusted.
- The dedicated image, and devcontainers whose project mounts
  terminal-config, get the whole profile folder, by default
  `~/.config/terminal-config`, read/write. Agents can read and change
  everything in it except the files below. That includes shell history
  shared with your VS Code devcontainers: they can read any secret typed into
  a command, or plant a command that you later recall outside t3-pod.
  `--config-profile` mounts that profile's folder instead, and `--isolated`
  mounts neither.
- Existing `bashrc`, `zshrc` and `inputrc` files in that folder are mounted
  read-only on top, because VS Code devcontainers run them. This is a
  default against accidental edits, not a guarantee against a hostile agent.
  A missing file isn't protected, so an agent can create it, and
  python-copier-template images add missing files from their templates. The
  profile's `.env` is also read-only, or hidden with `--no-env-file`. These
  mounts last until the file is replaced on the host, so restart t3-pod then.
- [Extra mounts](../how-to/mount-extra-paths.md),
  [GitHub grants](../how-to/github-access.md) and
  [GitLab grants](../how-to/gitlab-access.md) are visible to every process
  in the workspace. GitLab tokens stay on the host. If you opt into
  sharing GitHub `readonly`, every process
  there can copy the raw PAT and use all its permissions outside the broker,
  including in isolated projects. Revoke it on GitHub to invalidate copies.

Run [`t3-pod status`](#project-status) to
list the mounts, network access and grants in force.

## Network boundary

The container has loopback only. Proxy-aware clients reach public IPv4
destinations through a host CONNECT broker on port 443 by default. Other
ports require an exact host and port in the
live [HTTPS policy](../how-to/https-policy.md).

For public destinations the host broker resolves each name and rejects literal addresses,
non-global or multicast IPv4 answers and addresses on non-default host
routes. It checks all IPv4 answers and connects by numeric address.
IPv6, direct DNS, SSH and ordinary HTTP have no forwarding path.
The browser has a separate network namespace and a private relay pinned
to the inspected container ID and start time.
When `DISPLAY` is a TCP display on loopback, as `ssh -X` sets, a second
relay reaches only that display's port, which still checks its own
Xauthority cookie.

The launcher uses a private Chromium debugging pipe without a listening
port. Even without `xdg-open`, the pipe can install an isolated script
that applies [appearance defaults](../how-to/appearance.md) to the
project's T3 browser storage. No stored settings go back to the host.

An isolated listener in the top-level T3 page intercepts Ctrl,
Shift, Meta and middle clicks on external web links during capture.
Ordinary clicks let T3 handle internal actions first. A trusted press
can hand one destination to the host's `xdg-open`. A script opening
the same link during the click shares that allowance.

For T3 0.1.16, a page script substitutes a detached document for T3's
blank window during a recognized PR or sign-in button activation,
terminal link release or web link click. Only the isolated listener
can hand off the URL. It accepts one request during trusted event
dispatch. The Open browser consent flow has five seconds to set the
destination on that same substitute, until the next interaction.
T3 supplies button and terminal destinations. These depend on English
control labels and T3's terminal markup. A real blank popup can still
hand off an exact clicked anchor URL within one second and may flash.

Linked Items and otherwise unhandled PR and issue links get a desktop
menu that captures the address on right-click. Opening requires a
second trusted activation. Automatic navigation and frame content
receive no allowance. Loopback addresses stay local. The page
controls the link destination. The desktop browser has its own network
access and sessions, outside the workspace's HTTPS policy.

CONNECT limits destinations, not content. A tunnel can carry arbitrary
traffic to an approved endpoint. DNS queries can disclose data. Shared
hosting, public relays, route changes and globally addressed internal
services behind a default route need additional site policy. Browser
network confinement does not protect a desktop against another process
running as the same user. SELinux does not confine the containers:
labelling is disabled so they can reach the host broker sockets. The
host acceptance suite and deployment probe passed on a DLS RHEL 8
workstation with enforcing SELinux, and none of that day's SELinux denials
came from t3-pod, Podman or the browser. Validation on production networks
is still outstanding. See [](../how-to/deployment.md).

A separate GitLab broker accepts a session grant for one DNS name and
profile. A private IPv4 pin, given by the user or looked up on the host when
granting, allows only GitLab routes on port 443 at that address, subject to
DNS, host route checks, the live HTTPS hostname policy and TLS verification. CONNECT and TCP permissions stay unchanged.

### Outgoing tailnet access

Get site approval before [joining a tailnet from the pod](../how-to/tailnet.md).
Only the session's separate rootless Tailscale container joins. It runs
in userspace with no capabilities, no new privileges, a read-only root
and a private identity outside the pod. The launcher checks shields up,
route acceptance off and no Serve or Funnel configuration. It starts no
proxy listener there. Peers cannot initiate connections to this container,
the pod or the workstation through this feature.

The Tailscale container has ordinary network access, including to the site
network. The pod itself still has only loopback. Tailscale normally shares
a node's local and public addresses with its peers.

Each grant lets every pod process and the confined window send arbitrary
bytes to one exact peer and TCP port (default 443, never 22 or 23).
The broker checks the peer name on every dial and uses the numeric address
from that check. The client still verifies TLS against the original name.
The two paths share a limit of 64 tailnet connections. A narrower public
allowlist leaves these grants in force. `t3-pod https --deny-all` closes
open tunnels and blocks new ones.

Both linked environments and pairings in the window trust the pod. The
pod serves the window's T3 page, so a hostile agent could change the page
and use a pairing made there. The page reports online even though the
window has only loopback.

**Outgoing only still lets agents send project code to those machines.**
Anyone controlling the pod can use the granted T3 servers. A linked T3
with full access runs commands on its own machine, outside this sandbox.

### Explicit loopback forwarding

[Loopback forwards](../how-to/tcp-relay.md) expose one workspace port to
all local host users via the same container ID and start-time checks and
`podman exec` relay as the window. A reverse grant instead binds a dedicated
listener in the workspace network namespace and connects to exactly the
same port on host `127.0.0.1`. Neither direction authenticates the service
or its clients. Revocation closes the listener and active connections.
Both directions share the private TCP relay's 64-connection limit.

### TCP grants to private addresses

[TCP grants](../how-to/tcp-relay.md) (`--allow-ip`, `t3-pod tcp`) are a
separate path, approved per session and independent of the HTTPS
allowlist. A TCP grant never widens CONNECT access. Public DNS lookups still
reject every private or non-global address.

For each grant the launcher, from outside the container through Podman's
user namespace, adds the approved addresses to the container's loopback
interface and an nftables redirect from them to a listener that the host
holds in the container's network namespace. The host reads each
connection's original destination, checks it against the current grants and
connects from its own network identity. The container gets no route, no
capability, no device and no socket that could add a grant, and its
validation is unchanged. Revoking a grant removes its addresses and rules
and closes its open connections. If Podman doesn't answer, nothing can be
added. A revoke still takes effect on the host, which refuses the address, but
the container's rules and `/etc/hosts` can stay out of date until the next
change to a private address. If Podman says the container has stopped or
restarted, all grants and forwards are cleared.

What a grant opens: any process in the workspace can send arbitrary TCP
traffic to every granted address and port, as the host. Granting a range
grants every address in it. Granting a forwarding service gives the
workspace whatever it reaches. Grants must lie in private, shared,
benchmarking or documentation ranges: public, loopback, link-local,
multicast and reserved addresses are refused. The host's own interface
addresses are never reached: refused as a grant, and refused for each
connection inside a granted range. At most 64 connections are relayed at
once, which bounds the launcher's threads. Host names are resolved once, on
the host, when granted, and written to the workspace's `/etc/hosts`; in the
default profile the agent can edit that file, which changes only which
granted address a name reaches, and cannot stop a grant or revoke from
applying. UDP is not relayed.

## Project devcontainers

A [project devcontainer](../how-to/devcontainer.md) gets the same
[profiles](#profiles) and network boundary as the dedicated image. By default
it runs as root, as rootless devcontainers do in VS Code, and Claude Code's
root guard is bypassed with `IS_SANDBOX=1`. With `--strict` it runs as the
image's uid-1000 user; to load python-copier-template's root-only shell
setup, t3-pod then copies the image's `/root/terminal-config` into that
user's home. Container root reads `/root` for this copy; under keep-id
container root is an unrelated subordinate uid with no capabilities.

Before the container starts, on every launch and on every restart of a kept
container, the launcher (for devcontainers, its Podman wrapper) inspects it
and refuses to start it unless all of these hold:

- no network, private PID and IPC namespaces, no privileges or devices;
- security options exactly `no-new-privileges` and `label=disable`, plus the
  seccomp profile above for the dedicated image;
- for the default profile: root in the default rootless mapping, a writable
  root filesystem, effective and bounding capabilities exactly the six
  above, and no tmpfs mounts;
- for `--strict`: user 1000:1000 with the keep-id mapping, a read-only root
  filesystem, no capabilities and only the expected tmpfs mounts;
- the t3-pod label, and exactly the approved mounts.

The same checks apply when the devcontainer CLI restarts an existing
container. The CLI's own Podman calls are limited to a short allowlist,
and it can exec only into the validated container as its remote user.

Risks to accept before using it:

- **Host-side code.** `initializeCommand` and the image build run on the
  host, unsandboxed and with network access, as in VS Code. Approval covers
  `.devcontainer/`, the Dockerfile and the local build context. Commands can
  load other scripts, so t3-pod requires interactive approval on every launch
  for all but a simple `mkdir -p /path`. The same applies to extra build
  options, external inputs, symlinks and special files. `--yes` cannot grant
  this approval. Review dependencies yourself and approve only trusted
  projects. The check cannot pin remote content or prevent changes between
  approval and execution.
- **Parent workspace mounts.** A `workspaceMount` of the parent folder, as in
  ibek, is mounted read-only, and only the project is writable. With
  `--writable-parent`, every sibling folder becomes writable by the agent.
  That includes other projects' `.git/hooks`, `.devcontainer`, `.vscode`
  and `.claude` settings, which run on the host outside t3-pod. The launcher
  then refuses only when the parent contains t3-pod itself, its
  configuration, state or the terminal-config folder.
- **Merged `runArgs`.** Project `runArgs` are kept, dropped or refused by
  rule. Host networking and devices are never kept. X11 and EPICS UDP
  discovery are unavailable. [Channel Access over TCP](epics-ca-tcp)
  requires explicit access to the endpoints.
  Environment settings and extra mounts from `runArgs` get the same review
  as the configuration's own, and host container-engine sockets are refused.

Known limitations:

- Only python-copier-template images are supported
  ([#31](https://github.com/DiamondLightSource/t3-pod/issues/31)), and only
  on x86-64.
- With `--strict`, the uv-managed Python lives in the tmpfs home and is
  downloaded again by the setup hooks at each launch.
- The `gh`, `gh-auth` and `glab` clients and in-container `verify-sandbox` need
  `/usr/bin/python3`. Verification also needs `/usr/bin/curl` in the project image.
- The T3 log in the state directory is rewritten at each launch, but grows
  without limit during a session.
