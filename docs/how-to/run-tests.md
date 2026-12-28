# Run the test suites

For release checks on a rootless Podman host and the b8 baseline, see
[](acceptance.md).

For a worked T3 issue-to-PR example and setup instructions, see
[](pr-super-cycle.md).

```bash
uv sync
uv run pytest
uv run pyright src tests
uv run pre-commit run --all-files
uv run --locked t3-pod build
uv run --locked python -m tests.relay_smoke dedicated default
uv run --locked python -m tests.tailnet_smoke
uv run --locked python -m tests.providers
uv run --locked python -m tests.smoke
```

`tests/image.sh IMAGE` checks a built image with Docker, without a desktop
or credentials. CI runs it on x86-64 and ARM64.

The TCP grant smoke test uses a disposable rootless workspace and synthetic
listeners on the host's LAN address. It checks that a grant of that own
address is refused, then lifts the refusal so the address stands in for a
device, and grants it by address and by a host name that resolves only in
the launcher. It checks clients by name and
address, refused ungranted ports and addresses, a live grant, revoking an
open connection and, in the default profile, a reused container. Choose
`dedicated` or `devcontainer` and `default` or `strict`; the devcontainer
run also uses the image's `ssh`, `telnet` and `nc`. Run it from a folder that
allows executables, not `/tmp`.

The offline tailnet smoke test needs the pinned Tailscale image in local
Podman storage. With networking disabled and disposable state, it checks
for TCP listeners and Serve configuration, then checks container removal
on normal exit and after killing the launcher. It never signs in.

The offline provider test runs two workspaces against a disposable
profile. It checks Claude skill discovery, concurrent writes, file
replacement, recreation and isolation with a loopback model fixture.

The opt-in smoke test runs a real T3 server and Codex with a scripted
local model. It checks a worktree edit and test, branch naming,
browser pairing and reopening, broker shutdown, cross-project provider
history, optional read-only file access, and persistence after recreation.
It requires live PyPI access and a supported local browser.
It needs no provider login. No live model inference is tested.

## EPICS Channel Access

```bash
T3_TEST_EPICS=1 uv run --locked --with aioca python -m pytest tests/test_epics.py
```

This reads a synthetic PV through both [relay directions](epics-ca-tcp) using
an EPICS Base soft IOC and aioca (libca). Two loopback addresses stand in for
Podman namespaces. It does not test `caget`, the launcher CLI, a gateway,
private networks or Phoebus.

## Concurrent sign-ins

By hand, use two fresh project directories with
different `--config-profile` names. Start both before finishing either.
Cancel one and check the other can finish. Let a retry expire, then start
again. Verify the expected account in each window, start a provider
thread in each and check both after reopening. Projects sharing a provider
profile still share CLI logins.

## Migration

For the browser-free, two-image test and manual release checks, see
[](migration.md).
