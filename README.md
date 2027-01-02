# Nostreka Kottos

*A hundred hands for your agents.*

Nostreka Kottos is a standalone tool for running coding agents and CI jobs in
reproducible environments. The first use case is checking a fix against a
released application without changing the developer's own installation.

## Install

Prebuilt Linux (`amd64`, `arm64`) releases are published on GitHub Releases with SHA-256 checksums and GitHub build provenance attestations. Install and verify a pinned release:

```sh
./scripts/install.sh --version v0.1.0 --expected-protocol 1 --verify-attestation require
```

See [Releases and Distribution](docs/releasing.md) for manual verification, provenance checks, and rollback.

## Build

Requires Go 1.26 or newer and no private infrastructure. Running environments
requires Linux with [bubblewrap](https://github.com/containers/bubblewrap), for
example from `apt install bubblewrap`.

```sh
go build -o kottos ./cmd/kottos
```

## Quickstart

Run the included standalone example (`examples/hello-app`):

```sh
./kottos open examples/hello-app/kottos.profile.json --request-id req-demo-1
./kottos status
./kottos status --json
./kottos close <session-id> --result pass --screenshot screenshot.png
./kottos evidence <session-id> --json
./kottos evidence export <session-id> --out ./evidence-bundle
```

You can also open an example by profile name from the repository root:

```sh
./kottos open hello-app --json
```

Keep versions of an environment in the local image store and open them by name:

```sh
./kottos image add ./my-app            # a directory with a kottos.profile.json, prints <name>@<id>
./kottos image promote my-app@<id>     # latest becomes previous, this one latest
./kottos open my-app@latest
./kottos image gc                      # removes images that nothing uses
```

See [Image store](docs/profile-contract.md#image-store).

### On another machine

Environments can live on another Linux machine that you reach over SSH. Install
the same version of `kottos` there and name the machine with `--host`, or once
with `KOTTOS_HOST`:

```sh
export KOTTOS_HOST=user@build-host     # anything that `ssh` accepts

kottos image add ./my-app              # sends the directory
kottos open my-app@<id> --overlay ./my-changes --request-id req-1
curl http://127.0.0.1:<port>/          # the endpoint works here
kottos connect <session-id>            # after a lost connection or a restart
kottos evidence export <session-id> --out ./evidence-bundle
kottos close <session-id>
```

There is no server to run and no port to open. See
[Environments on another machine](docs/profile-contract.md#environments-on-another-machine)
for what the account there needs.

To run a test suite or a build there on exactly the files you have here, with
changes that are not committed yet, put `kottos run` in front of it. The output
and the exit status are those of the command:

```sh
kottos run --host user@build-host go test ./...
kottos run --host user@build-host -- sh -c 'pnpm install --frozen-lockfile && pnpm test'
```

Downloads and compiled packages stay there for the next run of the same project,
within limits of size, age and free disk space. See [Cache](docs/profile-contract.md#cache).

A lost connection does not stop the command. `run` reconnects, and with the same
`--request-id` you can get the result later without running it twice.

The machine can [limit](docs/profile-contract.md#limits-of-the-machine) how many
commands run at once and what they use, and your own policy decides
[which projects](docs/profile-contract.md#what-may-leave-your-machine) may be sent.

See [Commands on a snapshot](docs/profile-contract.md#commands-on-a-snapshot). To
keep a copy of the worktree and work in it yourself, use `snapshot`. `--host` is
optional:

```sh
kottos snapshot --out /tmp/my-copy --host user@build-host
```

See [Snapshots of a worktree](docs/profile-contract.md#snapshots-of-a-worktree).

### Options

All commands (`open`, `connect`, `status`, `close`, `evidence`, `image`, `cache`, `snapshot`, `run`, `version`) support:

- `--host <destination>`: run the command on that machine over SSH (default: `KOTTOS_HOST`, which `version` ignores)
- `--request-id <id>`: caller-supplied request identifier (generated automatically when omitted; see [Retries and recovery](docs/profile-contract.md#retries-and-recovery))
- `--json`: machine-readable JSON output for both success and error responses
- `--state-dir <dir>`: override the session state directory (default: `$XDG_STATE_HOME/kottos` or `~/.local/state/kottos`, or `KOTTOS_STATE_DIR`); holds the SQLite state database (`kottos.db`), redacted session logs, per-session volumes, post-close evidence bundles, the image store, and the caches of `run`
- `--overlay <path>`: attach a local directory path to `open`, read-only (passed as `KOTTOS_OVERLAY`, content digest recorded in evidence)
- `--policy <file>`: what profiles may request on `open` (default: `~/.config/kottos/policy.json`)
- `--owner <name>`: session owner recorded in SQLite and passed as `KOTTOS_OWNER` (default: current OS user)
- `--ttl <duration>`: session lifetime (e.g. `30m`, `60s`; capped by policy `max_ttl_seconds`)
- `--evidence-ttl <duration>`: post-close evidence retention window on `open` or `close` (default: `1h`; capped by policy `max_evidence_ttl_seconds`)
- `--max-slots <n>`: maximum concurrent active environments (default: `4`; capped by policy `max_slots`; excess requests fail with `busy`)

## Evidence and artifacts

Kottos collects secret-free logs, versions, input digests (`profile_sha256`, `overlay_sha256`), timings, outcomes, screenshots, and arbitrary artifacts for each session:

- Process output is redacted before it reaches the session log file, and reports/exports redact secrets before returning them.
- Environments receive a dedicated writable `KOTTOS_ARTIFACTS` directory that survives `close` for the retention window.
- Callers can attach screenshots and artifacts with `kottos evidence add <session-id> <file>...` or `kottos close <session-id> --result pass|fail --screenshot <file> --artifact <file>`.
- Export the full bundle (`report.json`, redacted `session.log`, and `artifacts/`) to a directory or `.tar.gz` archive with `kottos evidence export <session-id> --out <path>`.
- After the post-close retention window expires, evidence files and logs are purged automatically and retrieval returns `evidence_expired`.

## Permissions

An environment can write to its project directory and serve its endpoint. It
cannot see your home directory, credentials, container engine or network. A
profile can request more, and only your policy file can grant it. See
[Permissions](docs/profile-contract.md#permissions).

If Go is installed outside `/usr`, allow its directory first, for example with
`{"version": 1, "tool_dirs": ["/opt/go"]}`.

See [docs/profile-contract.md](docs/profile-contract.md) for the versioned profile contract (`version: 1`) and CLI JSON schema, and [examples/hello-app/README.md](examples/hello-app/README.md) for the example application.

## Checks

```sh
go test ./...
go vet ./...
go build ./...
```

See [Contributing](CONTRIBUTING.md) for the development and review process.

## License

[MIT](LICENSE)
