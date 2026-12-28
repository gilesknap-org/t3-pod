# Remember launch options

t3-pod remembers each project's launch options, so a plain `t3-pod` or
`t3-pod shell` launches it the same way again and reuses its kept container.

## Per project

The launch options are `--allow`, `--tailnet`, `--allow-ip`, `--forward`, `--mount`, `--mount-rw`,
`--devcontainer`/`--dedicated`, `--strict`, `--writable-parent`,
`--isolated`, `--config-profile`, `--env-file`, `--no-env-file` and
`--no-gh-auth`. Your answer to the devcontainer question is remembered too;
a project without a devcontainer is asked once it has one.

- A launch **without** any launch option uses the saved ones.
- A launch **with** any launch option uses only the options given, and they
  replace all the saved ones. To change one option, give the full set again.
- `t3-pod reset` forgets them, along with the kept container.

`--project`, `--show-access` and `--yes` are not launch options. The saved options live in
`~/.local/share/t3-pod/<key>/options.json`, out of the agent's reach.

```bash
t3-pod --mount ~/data --allow pypi.org files.pythonhosted.org
t3-pod            # the same mounts and hosts, the same container
t3-pod --strict   # only --strict now: no mount, and no HTTPS host list
                  # (public hosts, or only those in config.toml)
```

(host-wide-defaults)=
## Host-wide defaults

`~/.config/t3-pod/config.toml` adds options to every launch of every
project. It takes lists for `allow`, `allow-ip`, `mount`, `mount-rw` and
`gh-auth` (GitHub profiles to grant, as `t3-pod gh-auth --grant NAME` would):

```toml
allow = ["github.com", "api.github.com", "pypi.org", "files.pythonhosted.org"]
allow-ip = ["pmac-01:22,23"]
mount = ["~/reference-data"]
```

They are added to the project's own options, which are saved without
them, so a change to the file applies to every project. `allow` there
restricts projects that otherwise allow all public hosts. Use absolute or
`~` paths.

## Confirmation

The first prompt shows the workspace, shared or separate agent settings,
any environment file, extra mounts and network rules. Later prompts flag
changes. Approval saves these settings for future launches. Declining stops
the launch. `--yes` accepts the settings without asking. Devcontainer host
commands and additional GitHub grants have separate approval rules.

Unchanged launches skip the summary. Run `t3-pod --show-access` for the
full summary, including container privileges. This still launches the
session. With no session running, `t3-pod status` shows the saved options
without launching. Set `NO_COLOR` for plain prompts and errors.

## Keep live grants

[GitHub grants](github-access.md) update the project's remembered profile
names immediately. Each new interactive session asks about additional
profiles after automatic `readonly` access. Replacing launch options preserves the names.
`t3-pod reset` forgets them.

Live HTTPS and TCP changes in a desktop session last until it stops.
Use `--allow`, `--allow-ip` and `--forward` at launch for persistent rules. For an
interactive foreground launch, t3-pod offers to save changed network rules
when the owning command exits normally. Accepting saves and approves them
without copying host-wide defaults.
