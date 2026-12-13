# hsulabd: logs, log level and the one hsulab binary

## One hsulab per machine

On a machine where `hsulabd` is installed (`hsulab daemon install`) there is exactly one hsulab binary: the
daemon-managed one, which the daemon updates itself.

| Platform | Managed binary | Command on PATH |
| --- | --- | --- |
| macOS, Linux | `/usr/local/libexec/hsulabd/hsulab` | `/usr/local/bin/hsulab`, a link to the managed binary |
| Windows | `C:\Program Files\hsulab\hsulab.exe` | not linked yet (see below) |

The daemon keeps these links current when it starts, which is also after every automatic update, so an
existing install is fixed by the normal update path and needs no reinstall.

The per-user copy written by `install.sh` (`~/.local/bin/hsulab`) is replaced by a link to the managed binary
when the daemon starts. It does this as root, with two guards: the path is opened one component at a time without
following links, and the directories and the file must belong to the owner. A file of another owner, a link to
something else, or a directory that is a link is left alone and reported in the daemon log.

`hsulab update` on a machine with a managed binary does not install a second copy. It says that the daemon
keeps the binary current and exits. Machines without `hsulabd` keep the self-updating CLI: `hsulab update`
works there as before.

Windows: install.ps1 still installs the CLI to `%LOCALAPPDATA%\Programs\hsulab` and the daemon does not link
it. A Windows machine with the daemon therefore has the managed copy and the user copy until the owner
removes the user copy; this is an open decision (linking needs a symbolic link privilege or a machine PATH
change).

## macOS removal and replacement

An existing executable or service definition blocks a new install before it can
change the owner, Portal or ledger. A reinstall with retained settings respects
the previous automatic update choice. The updater replaces the managed executable
by rename. Both command links then resolve to the new file. A running process
keeps its old image until restart.

For a local, native preview use `mise exec -- sh tools/build-preview.sh`.
The script writes only the CLI to `dist/preview/hsulab` and performs no installation.
Check the computed version first with `mise exec -- sh tools/build-preview.sh --version-only`.
Keep local release tags current. The default target is the next patch after the
newest local stable tag. Set NEXT_VERSION to the planned stable tag for a minor
or major release. A dirty checkout is marked with +dirty. The preview itself
is a local build and is never published by this command.

A preview version such as `v0.1.34-dev.529447f` sorts before `v0.1.34` and after
`v0.1.33`. A bare `dev` build is excluded from automatic updates. A version
comparison never bypasses verification of the release signature and checksum.

Local `daemon uninstall` removes the launchd job first. If bootout fails, cleanup
proceeds only when launchctl reports the service is absent. The command clears
the managed hosts block, removes recorded loopback aliases created during this
boot and removes command links pointing to the managed executable. Earlier
versions did not record alias ownership. Those aliases and unrelated files are
left alone. Removing a link cannot recover a standalone CLI overwritten by an
earlier installation.

If cleanup fails, correct the reported problem and retry with the retained
managed executable. The machine key and settings survive normal uninstall.
Use `--purge` only to discard them. Local OS accounts are retained.

## Logs

Every long-running hsulab process writes its own log with a size cap and never to an unbounded file:

- `hsulabd` on macOS: `/var/log/hsulabd/hsulabd.log`. On Windows: `%ProgramData%\hsulabd\logs\hsulabd.log`.
- Linux: stderr, which systemd sends to journald (`journalctl -u hsulabd.service`). journald has its own size
  limit (`SystemMaxUse`, by default up to 10% of the disk, at most 4 GB); the unit adds nothing.
- `hsulab service` agents (macOS and Windows): `~/Library/Logs/hsulab/expose-<name>.log` and
  `%LOCALAPPDATA%\hsulab\logs\expose-<name>.log`. Linux agents use journald.

The file cap is 2 MB per file with three backups, so at most about 8 MB per process. When the file is full it is
renamed to `.1` and the oldest backup is deleted. A loop that writes continuously only rewrites those files. launchd
sends stdout and stderr of the daemon and the agents to `/dev/null`, because launchd appends to a file without
a limit. The running daemon writes nothing to stdout or stderr at the default level. When the daemon starts and its
launchd plist differs from this release, the plist is rewritten; launchd uses the new file at the next load (reboot or
reinstall). The old unbounded `/var/log/hsulabd.log` is removed then; launchd's open descriptor to it is harmless.

`hsulab daemon status` prints where the log is.

### Level

The default level is `warn`: errors and warnings are written, routine events (sessions, path changes, update
checks, policy accepted) are not. Identical warnings are written once an hour with a count of the repeats, so
a retry loop cannot flood the log.

- Daemon: `sudo hsulab daemon log-level info` (or `debug`, `error`, `default`). It stores the level in the
  daemon settings and restarts the service. Use `debug` briefly for support and set it back with
  `sudo hsulab daemon log-level default`.
- Agents: the level is read from `HSULAB_LOG_LEVEL` when the agent is created. Start `hsulab service ...` with
  `HSULAB_LOG_LEVEL=info` in the environment to make an agent that logs routine events; the variable is stored in the
  agent's definition. Agents have no settings file, so the level is set when they are created.

## Migration

An existing install needs no manual step. When the updated daemon starts it:

1. rewrites the launchd or systemd definition if it differs. launchd and systemd use the new file at the next load,
   so the running daemon is not unloaded and an update never leaves the machine without one,
2. removes `/var/log/hsulabd.log` if it is a regular file,
3. links `/usr/local/bin/hsulab` and the owner's `~/.local/bin/hsulab` to the managed binary.

Agents created by an earlier release are fixed the same way, by the agent itself. When a `hsulab service` agent
starts (it runs the new code after an update), it rewrites its own definition for its route if that differs, and
writes to its capped log file from then on. Only that user's file for that route is touched. The new definition
takes effect at the agent's next load.

Both release and preview builds include Connect 2. To keep the preview in a separate directory, add `--connect2` to the preview script.
This writes to `dist/preview-connect2/` (with
the platform's executable suffix). It does not install, start or sign the
binary. See [the Connect 2 notes](../internal/daemon/mesh/README.md).
