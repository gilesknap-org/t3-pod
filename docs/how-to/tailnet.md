# Reach other T3 servers on a tailnet

Use this when other T3 servers are already published with Tailscale Serve
at addresses such as `https://nas.example-tailnet.ts.net`. Only a separate
container for this pod joins the tailnet. The workstation stays off it.

**Get site approval before joining a tailnet from the pod.** Outgoing only
still lets agents send project code and credentials to machines they can
reach. Anyone controlling the pod can use the granted T3 servers. A linked
T3 with full access can run commands on its machine. Check the remote
permissions and restrict the device's access in your tailnet too.

## Launch and sign in

From a terminal in the project folder, give the full name of each peer.
Leave off the URL scheme and path. Each `--tailnet HOST[:PORT]` grants one
exact name and TCP port. The port defaults to 443. Repeat the option for
another port on the same machine or a different peer. Addresses, wildcards
and ports 22 and 23 are refused.

```bash
t3-pod --tailnet nas.example-tailnet.ts.net --tailnet nas.example-tailnet.ts.net:8444
```

If T3 uses port 8444 and another service uses 443, give only
`--tailnet nas.example-tailnet.ts.net:8444`. That leaves port 443 blocked.

1. Review the access summary. Include any other launch options you want
   to keep. A plain `t3-pod` reuses the [saved options](remember-launch-options.md).
   Turning tailnet access on or off recreates a kept container, losing
   packages installed in it.
2. On first use, follow the terminal link or scan the QR code. Sign in to
   the intended tailnet and arrange device approval if required. The
   device name starts with `t3-pod-` followed by the pod name. You have
   two minutes. Ctrl+C cancels the launch.
3. Use the full Serve URL, for example `https://nas.example-tailnet.ts.net:8444`,
   and complete T3 pairing with the remote server. You can link the
   environment to the T3 server in the pod, which uses the HTTPS proxy,
   or add it in the T3 window, which uses a fixed relay. A window opened
   later with `t3-pod window` has the same grants.

**Both ways of pairing require you to trust the pod.** Choose whichever is
more convenient. The pod serves the page in the window, so a hostile agent
could change that page and use a pairing you made there.

## If Tailscale is unavailable

If the container cannot start, the service is unreachable or sign-in fails
or times out, t3-pod warns you and continues without tailnet access for
that session. If the launcher cannot verify shields up, route acceptance
off and an empty Serve configuration, it stops the whole launch.

The first launch downloads the Tailscale image from Docker Hub. If the site
blocks Docker Hub, the container cannot start. The warning gives a
`podman pull` command that shows the reason.

If a granted name is missing from the peer list, t3-pod names it in a
warning. Other peers still work. Check the spelling and the device's
access to that peer. The broker checks the current peer list before every
connection. The pod and window share a limit of 64 tailnet connections.

If sign-in expires or the Tailscale container stops during the session,
tailnet connections fail. The rest of the pod stays up. Stop the session
and launch again to reconnect or sign in again.

## Check or withdraw access

`t3-pod status` shows granted names and ports for the running session or next launch.
The grants are separate from `--allow`, `https --set` and `https --agents-only`.
For an emergency stop, run `t3-pod https --deny-all` on the host. This also
closes existing tailnet tunnels in the window and pod, and status marks the
peers as blocked. Removing the last HTTPS rule has the same effect. Restoring
a nonempty or unrestricted policy allows the grants again. This does not undo
remote commands already sent.

To add or drop a peer or change a port, stop the session and launch
with the complete set of options you want. For example,
`t3-pod --dedicated` replaces all saved launch flags and starts the dedicated
image without a tailnet. The private identity stays in
`~/.local/share/t3-pod/<key>/tailscale/` for later use.

To sign out permanently, stop the session, run `t3-pod reset` in the project
folder and remove the matching device in the Tailscale admin console.
Reset signs the device out, then deletes the local identity, saved options
and kept container. If it cannot sign out, for example when offline, it
warns you and deletes them anyway. The device then stays authorised until
you remove it or its key expires.

Reset cannot remove the device from the admin console or revoke T3 pairings.
Revoke those separately on the remote T3 servers.
