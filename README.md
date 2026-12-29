# Nostreka Kottos

*A hundred hands for your agents.*

Nostreka Kottos is a standalone tool for running coding agents and CI jobs in
reproducible environments. The first use case is checking a fix against a
released application without changing the developer's own installation.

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
./kottos close <session-id>
```

You can also open an example by profile name from the repository root:

```sh
./kottos open hello-app --json
```

All commands (`open`, `status`, `close`, `version`) support:

- `--request-id <id>`: caller-supplied request identifier (generated automatically when omitted; repeated `open` with the same active `request-id` reuses the running session)
- `--json`: machine-readable JSON output for both success and error responses
- `--state-dir <dir>`: override the session state directory (default: `$XDG_STATE_HOME/kottos` or `~/.local/state/kottos`, or `KOTTOS_STATE_DIR`); holds the SQLite state database (`kottos.db`), session logs, and per-session volumes
- `--overlay <path>`: attach a local directory path to `open`, read-only (passed as `KOTTOS_OVERLAY`)
- `--policy <file>`: what profiles may request on `open` (default: `~/.config/kottos/policy.json`)
- `--owner <name>`: session owner recorded in SQLite and passed as `KOTTOS_OWNER` (default: current OS user)
- `--ttl <duration>`: session lifetime (e.g. `30m`, `60s`; capped by policy `max_ttl_seconds`)
- `--max-slots <n>`: maximum concurrent active environments (default: `4`; capped by policy `max_slots`; excess requests fail with `busy`)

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
