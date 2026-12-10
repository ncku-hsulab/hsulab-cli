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
