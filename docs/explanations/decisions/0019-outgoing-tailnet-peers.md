# 19. Outgoing connections to named Tailscale peers

Date: 2026-12-22

## Status

Proposed

## Context

A workstation may run a pod that needs to reach other T3 servers through
Tailscale Serve while the workstation itself must stay off the tailnet.
A linked environment uses the pod's T3 server as the client. Adding an
environment in the window makes Chromium the client. Both have only
loopback ([ADR 5](0005-loopback-only-network-with-host-brokers.md)).

## Decision

Give each project with `--tailnet` grants one rootless userspace Tailscale
container for the session. Keep its identity in private host state. Give
the workspace no Tailscale device, routes, credentials or control socket.

Start with shields up and route acceptance off. Check those preferences
and require an empty Serve configuration before starting the workspace.
Userspace Tailscale can forward incoming traffic to its own localhost.
Even a loopback proxy there could expose a way into the site. Run no such
listener. Open a fresh `tailscale nc` stream through `podman exec` for each
connection. Each grant is an exact peer and port. Serve may use a different
HTTPS port when 443 is taken, so default to 443 and allow explicit ports
except 22 and 23. Check the peer map at startup and before each dial.
Pass the checked address to `nc` so it cannot resolve the name elsewhere.

Extend the [CONNECT broker](0009-https-proxy-with-live-policy.md) with these
exact grants. Give the confined browser a fixed relay per grant through
the same broker. Chromium maps each granted name and port to its relay,
retaining the TLS hostname. Tell the local T3 page it is online through
the existing private debugging pipe. Otherwise Chromium's loopback-only
network prevents T3 from opening live connections after pairing.

## Consequences

- Failure to verify the safety settings stops the launch. If the container
  or sign-in is unavailable, the pod starts with no tailnet route. Keep
  the managed policy tied to the requested options so a temporary outage
  cannot discard packages in a kept container.
- The grants survive narrowing the public allowlist. An empty HTTPS policy
  stops both paths and closes their open tunnels.
- Only these sessions enable linked environments in T3's managed policy.
  Switching that policy recreates a kept container in either image mode.
- Anyone controlling the pod can use linked servers and send project data
  to peers. Access on the remote machine depends on that T3's permissions.
- See [](../../how-to/tailnet.md) for approval, sign-in and removal.
