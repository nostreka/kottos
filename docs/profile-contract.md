# Profile Contract (v1)

Nostreka Kottos uses a versioned JSON profile (`kottos.profile.json`) to describe how to start and check a local environment.

## Schema (`version: 1`)

```json
{
  "version": 1,
  "name": "hello-app",
  "description": "Standalone local HTTP example for Nostreka Kottos",
  "command": ["go", "run", "."],
  "workdir": ".",
  "port_env": "PORT",
  "env": {
    "APP_GREETING": "Hello from Nostreka Kottos"
  },
  "healthcheck": {
    "path": "/healthz",
    "timeout_seconds": 120
  }
}
```

### Fields

- `version` (integer, required): Contract version. Must be `1`. Any other value is rejected with `unsupported_profile_version`.
- `name` (string, required): Profile identifier matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `description` (string, optional): Human-readable summary.
- `command` (string array, required): Executable and arguments to run. Keep it in the foreground: the endpoint closes when it exits.
- `workdir` (string, optional): Working directory relative to the profile file (defaults to the profile's directory). It must lie in the project directory or in a granted path.
- `port_env` (string, optional): Environment variable name receiving the allocated loopback port (default: `PORT`).
- `env` (object of string to string, optional): Additional environment variables for the process.
- `healthcheck` (object, optional): HTTP readiness probe against `http://127.0.0.1:<port><path>`.
  - `path` (string, required): Path starting with `/`.
  - `timeout_seconds` (integer, optional): Readiness timeout in seconds (default: `15`).
- `ttl_seconds` (integer, optional): Requested session lifetime in seconds (default: `1800`; capped by policy `max_ttl_seconds`).
- `permissions` (object, optional): Access beyond the defaults, see [Permissions](#permissions).

Unknown fields are rejected.

## Permissions

`kottos open` runs the environment in a sandbox. By default it reaches:

- the project directory (the one that holds the profile), with write access unless it is a [stored image](#image-store),
- a private network with only a loopback interface. Kottos forwards the endpoint to it, and nothing leads out,
- the executable in `command` and the libraries in `/usr`,
- an empty temporary home directory.

The caller's environment variables, home directory, other processes and container engine sockets stay out of reach.

A profile can request more:

```json
"permissions": {
  "files": [{ "path": "../fixtures", "access": "read" }],
  "network": "loopback",
  "tools": ["sh", "git"],
  "resources": { "memory_mb": 2048, "cpus": 2, "processes": 256 }
}
```

- `files`: Paths relative to the profile file or absolute. `access` is `read` (default) or `write`. Symlinks are resolved first.
- `network`: `loopback` (default) or `host`, which shares the network of the host.
- `tools`: Names of further executables, found through the caller's `PATH`. Those in `/usr` need no grant. Others are absent from the command directories. A script needs its interpreter listed too, for example `env` and `node`.
- `resources`: Limits for the whole environment, enforced through a systemd user session.

### Policy

A profile only asks. The person running Kottos grants access in a policy file outside the project, by default `~/.config/kottos/policy.json`, or the one named with `--policy`:

```json
{
  "version": 1,
  "files": [{ "path": "/srv/fixtures", "access": "read" }],
  "network": "loopback",
  "tool_dirs": ["/opt/toolchains"],
  "resources": { "memory_mb": 4096, "cpus": 4, "processes": 512 },
  "max_slots": 2,
  "default_ttl_seconds": 1800,
  "max_ttl_seconds": 3600,
  "default_evidence_ttl_seconds": 3600,
  "max_evidence_ttl_seconds": 86400
}
```

- `files`: Absolute paths that profiles may request, including everything below them. A listed path is exposed only to a profile that requests it.
- `network`: The widest mode a profile may request.
- `tool_dirs`: Directories outside `/usr` that hold allowed tools. The whole directory becomes readable to a profile that uses a tool from it.
- `resources`: Upper bounds. They also apply to profiles that set no limit.
- `max_slots`: Maximum number of concurrent active environments (default: `4`). Requests beyond capacity fail atomically with `busy`.
- `default_ttl_seconds`: Default session lifetime in seconds when neither `--ttl` nor the profile sets one (default: `1800`).
- `max_ttl_seconds`: Upper bound on session lifetime. Requests above it fail with `permission_denied`.
- `default_evidence_ttl_seconds`: Default post-close evidence retention duration in seconds when `--evidence-ttl` is omitted (default: `3600`).
- `cache`: Limits of the [cache](#cache) of `kottos run`.
- `run`: [Limits](#limits-of-the-machine) of the commands of `kottos run`.
- `send`: Which worktrees may [leave this machine](#what-may-leave-your-machine) with `--host`.
- `max_evidence_ttl_seconds`: Upper bound on post-close evidence retention. Requests above it fail with `permission_denied`.

Without a policy file only the defaults and the profile's own resource limits apply.

A path given with `--overlay` is the caller's own grant and is mounted read-only.

### Refusals

Kottos checks a request before it starts or records anything, and answers `permission_denied`. Some requests are refused whatever the policy says:

- sockets, container engine sockets and directories that contain them,
- `/run`, `/proc`, `/sys`, `/dev` and `/`,
- a project or overlay that contains the home directory or the shared temporary directory,
- a project that could write to the policy file or to the state directory.

### Requirements and limits

The sandbox needs Linux, [bubblewrap](https://github.com/containers/bubblewrap) and unprivileged user namespaces. Kottos never falls back to running without it, and answers `sandbox_unavailable` instead. The same applies when requested resource limits cannot be enforced.

`tools` describes what an environment depends on. It does not stop a project from bringing its own executable, which runs within the same boundaries. Files that an environment writes to the project, such as Git hooks or scripts, are not restricted when you run them yourself later.

## Runtime Environment Variables

Kottos passes only `env` from the profile, a basic `PATH`, `HOME`, `TMPDIR` and `LANG`, and:

- `<port_env>` (default `PORT`): Ephemeral TCP port to serve on `127.0.0.1`.
- `KOTTOS_SESSION_ID`: Generated session identifier (`ses_...`).
- `KOTTOS_PROFILE`: Profile `name`.
- `KOTTOS_VOLUME`: Dedicated per-session writable volume directory, mounted only into this environment and removed on close or expiry.
- `KOTTOS_ARTIFACTS`: Dedicated per-session writable artifacts directory, mounted only into this environment and retained after close until `evidence_expires_at`.
- `KOTTOS_SLOT`: Allocated slot number (`1..max_slots`).
- `KOTTOS_OWNER`: Recorded session owner.
- `KOTTOS_OVERLAY`: Resolved path passed to `--overlay`, when set.

## Retries and recovery

Pass your own `--request-id` to `open` to be able to repeat it safely, for example after a lost connection. What a repeated `open` with the same profile and overlay does depends on the first one:

- still starting: waits for it and returns the same session with `"reused": true`,
- running: returns the same session with `"reused": true`,
- failed, timed out, canceled or killed while starting: starts again with a new session ID, also when you closed the interrupted session,
- closed, expired or stopped after it had been running: fails with `request_id_conflict`. Use a new identifier for a new environment.

An `open` that fails or is interrupted removes its processes, volume, log and slot. If `kottos` itself is killed or the machine restarts during `open`, the next `open`, `status` or `close` on the same state directory does this. After a restart, sessions that were running become `stopped`, and their volumes and slots are released.

`close` can be repeated. Once a session has ended, it succeeds with `"already_closed": true`. While another process is still opening the session, `close` fails with `session_starting`.

An environment ends itself when its lease (`expires_at`) is over, even if nobody runs `kottos` then. This includes processes that the command started in the background and left behind when it exited with status 0. Until then the endpoint keeps serving them. An environment also ends when the process that supervises it on the host, or its own first process, is killed. When it ends, by `close`, by its lease or because its supervisor is gone, the command gets one `SIGTERM` and up to 3 seconds to finish.

Kottos runs no background service. The volume, the slot and expired evidence of an environment that ended by itself are removed by the next `open`, `status` or `close` on the same state directory. On a machine that can be idle for long, run `kottos status` from a timer.

Recovery touches only processes that Kottos started for the session, and volumes in its own state directory that belong to a recorded session.

## Image store

The state directory holds a store of images. An image is an immutable copy of a profile directory. Its name is the `name` of the profile and its ID a digest of the content, so a session can always say exactly what it ran.

- `kottos image add <dir>` copies a directory with a `kottos.profile.json` into the store. The same content is stored once and returned with `"reused": true`. Files, directories and symbolic links are copied, and anything else is refused with `invalid_image`. An addition that fails or is interrupted never becomes an image.
- `kottos image promote <name>@<id>` makes an image `latest` and the former `latest` `previous`, in one step. Promoting the current `latest` changes nothing. With `--if-latest <id>`, or `none` when there was no `latest`, it fails with `channel_changed` if `latest` is another image by now.
- `kottos image list [<name>]` shows the images with their channels, active sessions and `path`. Treat the files there as read-only.
- `kottos open <name>@latest`, `<name>@previous` or `<name>@sha256:<digest>` opens an image. The session keeps it when `latest` moves on, and a retry with the same request identifier returns that session. Sessions share the files of an image, so the project directory is read-only for them. Write to `KOTTOS_VOLUME` instead. When the store has no image of that name, `<name>@latest` and `<name>@previous` name a profile in `./examples` or `./profiles` as before.
- `kottos image gc` removes the images that are neither `latest`, `previous` nor used by an active session. With `--max-bytes <n>` it removes the oldest of them only until the store takes at most `n` bytes. Images in use stay even when they exceed it, and the result then has `"over_budget": true`. It also removes what interrupted additions and cleanups left behind.

Nothing is removed on its own. An image that is only added is unused, so promote it or open a session on it before the next `gc`. Evidence of a closed session stays complete when its image is removed.

`gc` reports `freed_bytes`, the measured change of free space on the file system. It can differ from the `bytes` of the removed images. Where the file system shares blocks between copies, they are freed only with the last copy. Other programs writing to the same disk change it too.

## Environments on another machine

With `--host <destination>` a command runs on another machine. `KOTTOS_HOST` does the same for all commands except `version`. Kottos starts the system `ssh` with that destination, so your SSH configuration, keys, certificates and agent apply. It never asks for a password, and it neither reads nor stores credentials. Check the setup with `kottos version --host <destination>`.

### What the account on the host needs

- `kottos` in the `PATH` of non-interactive SSH commands. `ssh <destination> kottos version` must work. Both sides must speak the same remote version, otherwise commands fail with `incompatible_protocol` before they do anything. The same release on both sides always works.
- [bubblewrap](https://github.com/containers/bubblewrap) and unprivileged user namespaces, as for local environments. Root access is not needed.
- For profiles with resource limits, a systemd user session that stays after logout: `loginctl enable-linger <account>`. Without limits, environments also survive the end of the SSH connection unless systemd-logind is set to `KillUserProcesses=yes`.
- An SSH server that lets the account run commands and forward local ports to `127.0.0.1` (`AllowTcpForwarding local` or `yes`).
- Its own policy file, if profiles need more than the defaults.

### Which files are where

Files given to a command are on your machine: `--overlay`, the directory of `image add`, and the files of `evidence add`, `close --artifact` and `close --screenshot`. Kottos sends them over the same connection and removes them on the host after the command, or an overlay when its session ends. The whole directory is sent, including hidden and ignored files. A directory that contains your home directory or the shared temporary directory is refused. `evidence export --out` writes to your machine.

`--state-dir`, `--policy` and a profile path given to `open` are on the host, relative to the home directory there. To run a local directory, add it with `image add` first. `--owner` defaults to the account on the host.

### Endpoint and tunnel

`open` forwards the port of the endpoint through SSH. The `endpoint` is the same `http://127.0.0.1:<port>` on both machines, so `Host` and `Origin` are what the application expects. The tunnel listens only on `127.0.0.1`.

- One `ssh` process per session keeps the tunnel after `open` returns. It ends with `close`, and also when the session expires or somebody else closes it.
- After a lost connection or a restart of your machine, `kottos connect <session-id>` or the same `open` with the same `--request-id` restores the tunnel. Use `connect` when the tunnel seems up but does not answer: it always makes a new one.
- When the port is taken on your machine, the command fails with `port_unavailable`. When the server does not forward ports, it fails with `forwarding_refused`. A session that `open` has just started is closed again then. One that was running before stays.

### Lost connections

`connection_failed` means that SSH could not connect or lost the connection. It says nothing about the environment. An `open` that has reached the host with all its files continues there, and the same `open` with the same `--request-id` returns that session instead of starting another. Always pass your own `--request-id` for this. Interrupting `open` with Ctrl-C is different: it cancels the start on the host too.

`remote_unavailable` means that the host answered but `kottos` did not, for example because it is not in `PATH`.

### Output

The JSON is the same as for a local command, with `"host"` added to the envelope and to each session. A running session also has `"tunnel"`, which is `up` while its `ssh` process runs on this machine and `down` otherwise. Paths and process IDs in a session are those of the host. If `open` started a session but lost the connection before the tunnel was ready, the error envelope has the `"session"` too.

## Snapshots of a worktree

`kottos snapshot [<dir>] --out <dir>` copies the whole Git worktree around `<dir>` (default: the current directory) to a new directory. With `--host` the copy is on that machine, and a relative `--out` starts at the home directory there. It needs `git` on your machine only.

- The copy has every file that Git tracks or would offer to add, exactly as it is on disk: changed, new and binary files, permissions and symbolic links. Deleted files are missing, and so are ignored files, such as installed dependencies, and empty directories. Submodules and other repositories inside the worktree are copied the same way.
- Its `.git` has the current commit, the branch name and the index, so `git status` and `git diff` show the same changes, also on top of commits that you have not pushed. It has no history, other branches, remotes, hooks or settings.
- Nothing is written to your worktree. `--out` must not exist and appears only when the copy is complete and its digest matches. An interrupted copy is removed. If its process was killed, the next copy to the same `--out` removes what is left. Until then it is in `.<name>.kottos-partial` beside `--out`. Anything else with that name is refused and stays.
- Kottos does not track finished copies. Remove a copy yourself when you no longer need it. Only your account can read it.

Kottos refuses to copy, and names the files, in these cases:

| Code | Reason |
|---|---|
| `not_a_worktree` | `<dir>` is not in a Git worktree. |
| `incomplete_worktree` | There are unresolved conflicts, submodules that are not checked out or Git LFS files that are not downloaded. |
| `secret_files` | A new file has a name that usually means credentials, such as `.env`, `*.pem`, `*.key` or `.npmrc`. Ignore it to leave it out, or `git add` it to include it. Only names are checked, and tracked files are always copied. |
| `worktree_too_large` | The files together with the packed Git objects take more than 1 GiB, or than `--max-bytes`. The objects hold every file of the current commit and the index, also those that are deleted or left out by a sparse checkout. Repositories inside the worktree count too. |
| `worktree_changed` | Files changed while they were copied. Try again. |

The result has `"snapshot"` with `path`, `source`, `head`, `branch`, `sha256`, `files` and `bytes`, which count the files without `.git`. `sha256` identifies the names, permissions and content of the files without `.git`, so the same files always have the same one.

## Commands on a snapshot

`kottos run [<options>] [--] <command> [<argument>...]` takes a [snapshot](#snapshots-of-a-worktree) of the worktree around the current directory, runs a trusted command on it and removes the snapshot with everything that the command wrote, except its [cache](#cache). With `--host` this happens on that machine. Options come before the command.

```sh
kottos run --host build-host --env CI=1 go test -race ./...
```

- **Output**: stdout and stderr arrive separately while the command runs, and the exit status is that of the command: 127 when it was not found, 128 plus the signal when a signal ended it. When Kottos itself fails, the status is 125. Nothing is redacted. stdin is empty.
- **Files**: The command sees the copy at the path that the files have on your machine and starts in the same directory, so paths in messages are right on both. Your worktree never changes. Ignored files are missing, so install dependencies in the same command: `sh -c 'pnpm install && pnpm test'`. The cache makes that quick.
- **Variables**: The command gets `PATH` of the machine it runs on, `HOME`, `TMPDIR`, `LANG`, `USER`, `LOGNAME` and the variables of the [cache](#cache). Add others with `--env <name>`, which takes the value from your environment, or `--env <name>=<value>`. Values do not show in process listings on the host.
- **Tools**: They are those of the machine. To require the same version as on yours, name a command that prints it, such as `--same-output "go env GOVERSION"`. It runs on both sides first, and if the output differs, `run` fails with `tool_mismatch`. The option can be repeated. Its words are split at spaces, without a shell.
- **End**: All processes of the command end with it, including those in the background. Ctrl-C and the time limit stop them with `SIGTERM` and up to 3 seconds to finish. The limit is one hour, or `--timeout <duration>`. `run` then fails with `canceled` or `timeout`.

### Lost connections and repeated runs

With `--host` the command does not depend on the connection. The host keeps its output and result, readable only by your account there, until 24 hours after its end.

- After a lost connection `run` prints a notice to stderr and reconnects for up to 5 minutes. The output continues where it stopped, without gaps or repeated parts.
- When `run` gives up with `connection_failed`, or was itself killed, the command goes on. Get its whole output and its result with the same request ID and without a command. Pass your own `--request-id` to know it in any case:

  ```sh
  kottos run --host build-host --request-id build-1 -- make
  kottos run --host build-host --request-id build-1            # output and result
  kottos run --host build-host --request-id build-1 --cancel   # stops it
  ```

- A request ID starts a command once. Repeating the whole `run` with it returns the output and the result of the first one, also after a failure. It also keeps that result when only `--timeout`, `--no-cache` or `--owner` differ. With another command, other variables or changed files it fails with `request_id_conflict`. Use a new ID to run something again.
- `SIGINT`, `SIGTERM` and `SIGHUP` to `kottos` stop the command on the host too, and so does closing its output, as in `kottos run ... | head`. Only a killed `kottos` cannot do that.

| Code | Meaning |
|---|---|
| `run_not_found` | The host has started no command with this request ID, or its result was removed. |
| `run_lost` | Nobody knows how the command ended, because `kottos` on the host was killed or the machine restarted. What it printed until then is returned. It is not started again. |
| `run_failed` | There is no exit status, for example because the sandbox was killed for using too much memory, or the command printed more than 1 GiB. |

Without `--host` the command ends with `kottos`, and nothing is kept.

With `--json`, stdout has only the envelope and both outputs of the command go to stderr. `"ok"` is `true` whenever the command ran to its end, also with a non-zero `exit_code`:

```json
"run": {
  "command": ["go", "test", "./..."],
  "dir": "/home/me/project",
  "exit_code": 0,
  "duration_ms": 61220,
  "cpu_ms": 237067,
  "memory_peak_bytes": 2580676608,
  "cache": { "owner": "builder", "project": "github.com/example/project", "toolchain": "b09a86c1c1cc", "reused": true },
  "snapshot": { "source": "/home/me/project", "head": "...", "sha256": "...", "files": 759, "bytes": 7187324 }
}
```

`cpu_ms` and `memory_peak_bytes` cover all processes of the command together, the latter including the page cache of its files. `duration_ms` leaves out the copy.

The command needs no profile and no policy, because whoever can start it can sign in there anyway. It still gets a sandbox, which keeps accidents away from the account: a home directory with nothing but the cache, its own `/tmp` and no access to `/run`, other processes, `sudo`, container engines or files outside the copy. `/usr`, `/etc`, `/opt`, `/nix` and the `tool_dirs` of the [policy](#policy) are readable. The network is that of the machine. Programs that create user namespaces themselves, such as bubblewrap or the sandbox of a browser, may not work inside.

The machine needs bubblewrap, cgroup v2 and a systemd user session. An SSH login starts one, but only `loginctl enable-linger <account>` keeps it, and with it the command, when the last connection is lost. Each run has a systemd scope of its own. `resources` in the policy does not apply to it, `run` does. To limit an account as a whole, set `MemoryMax` or `CPUQuota` on its `user-<uid>.slice`.

### Limits of the machine

`run` in the [policy](#policy) of the machine that runs the commands limits them. Nothing is limited without it, except the time:

```json
"run": { "max_concurrent": 1, "resources": { "memory_mb": 16384, "cpus": 12, "processes": 4096 }, "max_timeout_seconds": 3600 }
```

- `max_concurrent`: How many commands run at the same time. Another one fails at once with `busy`, before it sends its files, and has not started. Its request ID can be used again. The place is free when the command and its cleanup have ended, also after a lost connection or when `kottos` was killed. A caller that stops sending its files loses the place after a minute.
- `resources`: Limits for all processes of a command together. A command that needs more memory is killed and gives `run_failed`.
- `max_timeout_seconds`: The longest time limit. It shortens a longer `--timeout`.

### What may leave your machine

`send` in the policy of your own machine keeps worktrees from being sent by mistake. It holds for `run` and `snapshot` with `--host`:

```json
"send": { "hosts": ["user@build-host"], "projects": ["github.com/example/*"] }
```

- `hosts`: The destinations, written as in `--host`.
- `projects`: The addresses of the Git remote `origin` without protocol and `.git`. A `*` stands for any text without a slash. Repositories inside the worktree, such as submodules, have to match too. A repository without an `origin` goes by its place on your machine.

Everything else fails with `permission_denied` before anything is sent. So do variables given with `--env` and commands that seem to hold a secret. New files that usually hold credentials are refused [anyway](#snapshots-of-a-worktree). Kottos always reads `send` from the default policy file, because `--policy` names a file on the host.

### Cache

What a command writes to `~/.cache` stays for later runs on that machine, so they neither download nor compile the same again. Go, pip, uv and Yarn use that directory anyway. Kottos also points these there: `GOMODCACHE`, `npm_config_cache`, `pnpm_config_store_dir` (pnpm 11 and newer) and `BUN_INSTALL_CACHE_DIR`. `--env` replaces them. Of `~/.cargo`, only the downloaded crates and Git repositories stay. Everything else in the home directory goes with the run, including credentials and settings that a command writes there. A program that keeps credentials in `~/.cache` itself leaves them to later runs, so use `--no-cache` for it. Go also remembers the results of tests whose inputs have not changed. Pass `-count=1` to run them again.

- **Who shares it**: Runs with the same owner, project and toolchain, also at the same time. The owner is `--owner` or the account on the machine. The project is the address of the Git remote `origin`, so all worktrees and clones share it. Without an `origin`, or when its address is a relative path, it is the place of the repository. The toolchain covers the system release and the compilers, runtimes and package managers in `PATH`. After an update of any of them, the next run starts with an empty cache. `"reused": false` marks the first run with a cache.
- **Without it**: `--no-cache` gives the command an empty `~/.cache` and keeps nothing.
- **Limits**: Before and after each run Kottos removes caches that nobody has used for 7 days, and then the least recently used ones until all together take at most 20 GiB and 20% of the disk is free. A cache in use always stays, also while its command runs on after a lost connection. If there is still less free space before a run, also one with `--no-cache`, it does not start and fails with `disk_full`. The result of an earlier run remains available. A single run can exceed the limits until it ends.

`cache` in the [policy](#policy) changes the limits:

```json
"cache": { "max_bytes": 21474836480, "max_age_seconds": 604800, "min_free_percent": 20 }
```

`kottos cache list` shows the caches with their size and last use. `kottos cache gc` applies the limits now, for example from a timer on a machine where runs are rare. `kottos cache gc --max-bytes 0` removes every cache that is not in use, which also helps when a broken one is suspected. Both work with `--host`.

A cache separates projects to keep them from filling or breaking each other's files. It is no barrier against a command that means harm, because all of them run as the same account.

## Evidence and retention

Each running session collects execution evidence without leaking secrets:

- **Secret redaction**: stdout and stderr from the environment are redacted in real time before writing to the session log. Values of sensitive profile `env` keys (such as `*_SECRET`, `*_TOKEN`, `*_KEY`, `*_PASSWORD`) and common credential patterns (`KEY=value`, `Authorization: Bearer ...`, URL credentials, PEM private keys, JWTs, `ghp_`/`sk-`/`AKIA` tokens) are replaced with `[REDACTED]`. Summaries, startup error tails, and `.log`/`.txt` artifacts are redacted as well. With an intact profile, artifacts whose filename or directory contains a detected secret are omitted from reports and exports (and rejected by `evidence add`). If the profile file is deleted or modified after `open`, `close` still stops the session, `--summary` is replaced with `[REDACTED]`, `.log`/`.txt` artifacts are omitted from reports and exports (while `session.log`, redacted on write, remains available), `evidence add` for `.log`/`.txt` fails with `redaction_unavailable`, and non-text artifacts and screenshots are preserved under neutral names (`screenshots/screenshot-<n><ext>`, `artifact-<n><ext>`, keeping only known safe extensions) across `evidence`, `report.json`, and both export formats.
- **Inputs, versions, timings and outcome**: `kottos evidence <session-id> --json` returns `kottos_version`, profile version and `sha256`, overlay `sha256`, `request_id`/`close_request_id`, `created_at`, `ready_at`, `startup_ms`, `closed_at`, `duration_ms`, `outcome` (`passed`, `failed`, `canceled`, `expired`, `unknown`), redacted log metadata, and attached screenshots/artifacts.
- **Screenshots and artifacts**: environments can write files into `KOTTOS_ARTIFACTS`, and callers can attach files via `kottos evidence add <session-id> <file>... [--kind screenshot|artifact]` or `kottos close <session-id> --screenshot <file> --artifact <file>`.
- **Export**: `kottos evidence export <session-id> --out <dir-or-tar.gz>` writes `report.json`, redacted `session.log`, and `artifacts/`.
- **Bounded post-close retention**: when a session closes, expires, or stops, its evidence remains retrievable until `evidence_expires_at` (default `1h`, configurable via `--evidence-ttl` and capped by policy `max_evidence_ttl_seconds`). Once expired, Kottos purges the evidence directory and session log file and returns `evidence_expired`. Failed or interrupted `open` attempts clean up their evidence directory immediately.

## CLI Output Contract

All commands (`open`, `connect`, `status`, `close`, `evidence`, `image`, `cache`, `snapshot`, `run`, `version`) accept `--request-id <id>` (auto-generated when omitted) and `--json` for structured output.

Success envelope for single-session commands (`open`, `close`):

```json
{
  "ok": true,
  "request_id": "req_...",
  "command": "open",
  "session": {
    "id": "ses_...",
    "state": "running",
    "profile_name": "hello-app",
    "profile_version": 1,
    "endpoint": "http://127.0.0.1:43210"
  }
}
```

Success envelope for `status --json` (always includes `"sessions"`, returning `[]` when no sessions match; querying a specific `<session-id>` also populates `"session"`):

```json
{
  "ok": true,
  "request_id": "req_...",
  "command": "status",
  "sessions": []
}
```

`image add` and `image promote` return `"image"`, `image list` returns `"images"`, and `image gc` returns `"gc"` with `removed`, `kept`, `leftovers`, `store_bytes`, `over_budget`, `freed_bytes`, `free_bytes_before` and `free_bytes_after`. `cache list` returns `"caches"` and `cache gc` returns `"cache_gc"` with `removed`, `kept`, `store_bytes` and `over_budget`. `snapshot` returns `"snapshot"` and `run` returns `"run"`.

Error envelope (with non-zero exit status):

```json
{
  "ok": false,
  "request_id": "req_...",
  "command": "open",
  "error": {
    "code": "unsupported_profile_version",
    "message": "unsupported profile version: got 2 (supported: 1)"
  }
}
```

Error codes: `invalid_arguments`, `unknown_command`, `incompatible_protocol`, `profile_not_found`, `invalid_profile`, `unsupported_profile_version`, `invalid_policy`, `permission_denied`, `sandbox_unavailable`, `invalid_overlay`, `request_id_conflict`, `busy`, `session_starting`, `session_not_found`, `image_not_found`, `invalid_image`, `channel_changed`, `disk_full`, `not_a_worktree`, `incomplete_worktree`, `secret_files`, `worktree_too_large`, `worktree_changed`, `evidence_expired`, `invalid_artifact`, `redaction_unavailable`, `start_failed`, `tool_mismatch`, `run_failed`, `state_error`, `canceled`, `timeout` and `internal_error`. With `--host` also `connection_failed`, `remote_unavailable`, `port_unavailable` and `forwarding_refused`.

`kottos version [--require-protocol <n>] [--json]` reports build and source identity (`version`, `commit`, `build_date`, `source_repo`, `protocol_version`, `profile_version`, `go_version`, `os`, `arch`). When `--require-protocol` does not match the binary's `protocol_version`, it exits non-zero with `incompatible_protocol`.
