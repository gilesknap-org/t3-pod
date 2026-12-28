# Command reference

Run these in a **host terminal** in the project folder, or add
`--project PATH`, or `--pod NAME` to choose a pod by the name that
`t3-pod list` shows. For the access commands, `--project` and `--pod` go after
the command name. `t3-pod --help` shows the launch options for your installed version. The
access commands have their own help, such as `t3-pod https --help`.

## Start or join a session

| Command | What it does |
| --- | --- |
| `t3-pod` | Start a session and open the T3 window. Same as `t3-pod start` |
| `t3-pod claude [ARGS]` | Run Claude Code in this terminal |
| `t3-pod codex [ARGS]` | Run Codex in this terminal |
| `t3-pod shell` | Open a shell in the workspace |
| `t3-pod exec -- COMMAND` | Run any command in the workspace |

The last four join the running session, or start one if there is none. See
[Work from the terminal](../how-to/terminal.md) for when a session ends.

## Manage a session

| Command | What it does |
| --- | --- |
| `t3-pod window` | Reopen the T3 window of a running session |
| `t3-pod status` | [Show what the project can reach](project-status): network, mounts and grants. Without a session, shows what the next launch would use |
| `t3-pod list` | [List every pod](pod-names) by name: running or not, image, folders and GitHub grants |
| `t3-pod verify` | [Check the isolation](../how-to/verify-workspace.md) of a running session |
| `t3-pod stop` | End the session, even with terminals attached |
| `t3-pod reset` | Remove the stopped container, saved launch options and local Tailscale identity, signing it out if possible. Keeps files, T3 threads and logins in provider profiles |
| `t3-pod build` | [Build the dedicated image](../how-to/installation.md) on this host |
| `t3-pod --version` | Show the installed version |

## Change access while running

These need a running session, except the commands that save, list or delete
tokens in the host keyring. See
[HTTPS](../how-to/https-policy.md), [TCP](../how-to/tcp-relay.md),
[GitHub](../how-to/github-access.md) and [GitLab](../how-to/gitlab-access.md).

| Command | What it does |
| --- | --- |
| `t3-pod https` | Show the HTTPS rules |
| `t3-pod https --set DOMAIN ...` | Replace the rules |
| `t3-pod https --remove DOMAIN ...` | Remove exact rules |
| `t3-pod https --agents-only` | Limit public HTTPS to Claude Code and Codex hosts. Tailnet grants remain |
| `t3-pod https --deny-all` | Block all HTTPS, including agents and open tailnet tunnels |
| `t3-pod https --reset` | Restore the rules from launch |
| `t3-pod tcp` | List TCP grants |
| `t3-pod tcp --grant HOST[:PORTS]` | Let the workspace reach a host. `--revoke` withdraws it |
| `t3-pod forward` | List forwarded ports |
| `t3-pod forward PORT[:HOSTPORT]` | Publish a workspace port on host loopback. `--revoke PORT[:HOSTPORT]` withdraws it |
| `t3-pod gh-auth --add NAME` | Save or replace a GitHub token in the host keyring. Add `--grant` to grant it too |
| `t3-pod gh-auth --saved` | List saved GitHub tokens by name |
| `t3-pod gh-auth --delete NAME` | Delete a saved GitHub token from the keyring |
| `t3-pod gh-auth --grant NAME ...` | Grant saved profiles and remember them for this project |
| `t3-pod gh-auth --list` | List granted GitHub profiles |
| `t3-pod gh-auth --remove NAME` | Withdraw one grant. `--clear` withdraws them all |
| `t3-pod glab-auth ...` | Takes `--add`, `--saved`, `--delete`, `--grant`, `--list` and `--remove` for GitLab, with `--host HOST` for a self-managed server. With `--grant`, `--internal` finds and pins a private address, or `--internal-ip IP` pins one you give |

## Launch options

Put these before `claude`, `codex` or `exec`, as in
`t3-pod --isolated claude`. End an `--allow` list with `--`, as in
`t3-pod --allow example.org -- claude`. Launch options apply only when starting
a session, and t3-pod
[remembers most of them](../how-to/remember-launch-options.md) for the project.

| Option | Effect |
| --- | --- |
| `--allow DOMAIN ...` | Limit HTTPS to names, `host:port` or `*.suffix` rules |
| `--tailnet HOST[:PORT]` | Reach one [Tailscale peer](../how-to/tailnet.md) and port from the pod and window. Exact `NAME.TAILNET.ts.net`, default port 443. Repeatable. Ports 22 and 23 are refused |
| `--allow-ip HOST[:PORTS]` | Grant TCP to an IPv4 address, CIDR range or host name. Repeatable |
| `--forward PORT[:HOSTPORT]` | Publish a workspace port on host loopback. Repeatable |
| `--mount PATH`, `--mount-rw PATH` | [Mount extra files](../how-to/mount-extra-paths.md) at `/mnt/<name>`, read-only or writable. Repeatable |
| `--devcontainer`, `--dedicated` | Use the [project's devcontainer](../how-to/devcontainer.md) or the dedicated image without asking |
| `--writable-parent` | Let agents write to the devcontainer's parent workspace |
| `--name NAME` | [Name the pod](pod-names) instead of after its folder. Lowercase letters, digits and hyphens; unique. Kept for later launches |
| `--strict` | Run as uid 1000 with a read-only system and no `apt`. Removes the container at exit |
| `--isolated` | Use [separate agent logins and settings](isolated-logins), not your shared ones |
| `--config-profile NAME` | Use a separate, persistent [provider profile](../how-to/provider-profiles.md) |
| `--env-file PATH`, `--no-env-file` | Choose another environment file, or none |
| `--no-gh-auth` | Skip all GitHub grants at startup |
| `--show-access` | Show the full access summary. Not remembered |
| `-y`, `--yes` | Approve prompts, except new or changed devcontainer host code. Not remembered |
