# What can go where

Every path out of the container goes through something on the host that you
control. Reverse grants to host loopback are left out of the diagram.

![Allowed paths: HTTPS clients go through the HTTPS proxy and its live policy to public IPv4 hosts; gh, git and glab go through the GitHub or GitLab broker, which adds a keyring token; ssh, telnet and EPICS CA to a granted address go through the TCP relay to private devices; a host loopback port is forwarded into a server in the pod; a web link clicked in T3 is handed by the confined window to the desktop browser. Blocked paths: HTTPS to private or literal addresses, ports 22 and 23 over HTTPS, and names or ports outside the policy are refused by the proxy; DNS, IPv6 and UDP have no route; loopback links stay in T3.](../_static/diagrams/what-goes-where.svg)

- HTTPS: [](../how-to/https-policy.md). Change the policy live with
  `t3-pod https`; `--deny-all` is the emergency stop. The proxy refuses plain
  HTTP requests.
- [Tailnet peers](../how-to/tailnet.md) (optional, outside the diagram):
  the pod's T3 server uses CONNECT. The confined window has a fixed relay
  per name and port to the same broker. The broker opens a stream to
  that peer and port (default 443) through a separate userspace Tailscale
  container. Both paths
  keep TLS end to end and stop on `https --deny-all`.
- GitHub and GitLab: [](../how-to/github-access.md),
  [](../how-to/gitlab-access.md). Every process in the pod can use every grant.
- TCP grants, forwards and reverse grants to host loopback:
  [](../how-to/tcp-relay.md). The relay is separate from the HTTPS policy.
- Links open in your desktop browser, which has its own network and logins,
  outside the workspace's policy ([](../how-to/terminal.md)).
