# Nostreka Kottos

*A hundred hands for your agents.*

Nostreka Kottos is a standalone tool for running coding agents and CI jobs in
reproducible environments. The first use case is checking a fix against a
released application without changing the developer's own installation.

## Build

Requires Go 1.26 or newer and no external dependencies or private infrastructure.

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
- `--state-dir <dir>`: override the session state directory (default: `$XDG_STATE_HOME/kottos` or `~/.local/state/kottos`, or `KOTTOS_STATE_DIR`)
- `--overlay <path>`: attach a local directory path to `open` (passed as `KOTTOS_OVERLAY`)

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
