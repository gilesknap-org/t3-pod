# Control outbound HTTPS

Run these commands on the host in your project folder.
The container has loopback only. Applications that support `HTTPS_PROXY`
can request a tunnel to a public IPv4 destination on port 443 by default. To narrow
this to specific DNS names at launch, use an allowlist. Loopback is in
`NO_PROXY`, so local servers such as T3's own are reached directly.

```bash
t3-pod shell \
  --allow github.com pypi.org files.pythonhosted.org
```

Quote wildcard entries such as `'*.example.org'`. They cover subdomains
only. Add any domains required by your provider. The example above
does not allow agent APIs.

To grant a different port use an exact name, for example
`--allow example.org example.org:8443`. This permits both 443 and 8443.
A bare name or wildcard covers only 443. A port-qualified name covers
only that port. Ports 22 and 23 remain blocked. Each public tunnel still requires
public IPv4 answers and passes the same route checks. CONNECT carries
arbitrary bytes, so grant only trusted services. Plain HTTP proxy requests
are refused.

[Tailnet grants](tailnet.md) are separate from the public list. They remain
available with a narrowed list, including `--agents-only`. An empty list
(`--deny-all` or removing the last rule) cuts them off too.

## Change the policy of a running workspace

From another host terminal, inspect or change a running workspace without
restarting T3. Each command prints the resulting policy. An unrestricted
policy prints `Fully open: any public host on port 443`.

For the policy together with TCP grants, forwards, mounts and forge grants,
run [`t3-pod status`](#project-status).

```bash
t3-pod https --list
t3-pod https --set github.com api.github.com '*.example.org' dev.example.org:8443
t3-pod https --remove '*.example.org'
t3-pod https --deny-all
t3-pod https --reset
```

`--set` replaces the entire list and can widen access. Use ASCII DNS names.
Matching ignores case. A wildcard matches one or more complete labels
below its suffix, excluding the suffix itself. `--remove` requires existing
entries and removes whole rules. Another matching wildcard still grants
access. To narrow unrestricted access, first use `--set` or `--deny-all`.
Removing the last rule denies all destinations. Invalid changes leave
the previous policy in force. `--reset` restores the launch list, including
unrestricted public IPv4 if launched without `--allow`.

Live changes last for the desktop session. Foreground launches can
[save changes at exit](remember-launch-options.md). The
control socket lives outside the container mounts. CONNECT and GitHub
share the policy. Withdrawal
shuts down affected upstream sockets, including
open tunnels. Interrupted GitHub downloads may be partial even when the
response began with a success status. Already sent data and completed
actions cannot be recalled.
In-progress DNS lookups or connection attempts may finish. Changes leave
GitHub grants intact, so restoring access can reactivate their use.
Use the host `verify` command for the current PyPI expectation. Running
`verify-sandbox` directly inside the container uses the launch expectation.

See [](../explanations/security-model.md) for how the broker checks
destinations and what an allowlist cannot prevent.

## Keep signed-in agents connected

From the host, replace the running workspace's HTTPS rules and check the
exact names in effect.

```bash
t3-pod https --agents-only
t3-pod https --list
```

| Signed-in client | Model requests | OAuth refresh |
| --- | --- | --- |
| Claude Code (Claude account) | `api.anthropic.com` | `platform.claude.com` |
| Codex (ChatGPT account) | `chatgpt.com` | `auth.openai.com` |

A local proxy rejecting CONNECT saw the model hosts with unexpired
synthetic profiles and the additional refresh hosts with expired profiles
in Claude Code 2.1.346 and Codex CLI 0.177.4. This checks destinations
only. Sign in before restricting access. Other versions, initial login,
API keys, custom providers and tools may need different hosts.

Any process in the pod can reach these names. The proxy cannot restrict
access by process or API path. Public IPv4 and route checks still apply.
The preset closes disallowed tunnels and blocks PyPI and GitHub through
the broker. Separate TCP grants are unaffected by all HTTPS controls.
Launch `--allow` and live `--set` grant only the rules you supply. Include
the names above explicitly if you need them alongside other hosts.

Use `t3-pod https --deny-all` as an emergency stop
for all brokered HTTPS, including both agents. If agents lose access,
run `t3-pod https --agents-only` from the host and
retry the prompt. Use `--reset` instead to restore the launch policy,
which may block the agents or allow unrestricted public access.
