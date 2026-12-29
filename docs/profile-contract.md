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
    "timeout_seconds": 30
  }
}
```

### Fields

- `version` (integer, required): Contract version. Must be `1`. Any other value is rejected with `unsupported_profile_version`.
- `name` (string, required): Profile identifier matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `description` (string, optional): Human-readable summary.
- `command` (string array, required): Executable and arguments to run.
- `workdir` (string, optional): Working directory relative to the profile file (defaults to the profile's directory).
- `port_env` (string, optional): Environment variable name receiving the allocated loopback port (default: `PORT`).
- `env` (object of string to string, optional): Additional environment variables for the process.
- `healthcheck` (object, optional): HTTP readiness probe against `http://127.0.0.1:<port><path>`.
  - `path` (string, required): Path starting with `/`.
  - `timeout_seconds` (integer, optional): Readiness timeout in seconds (default: `15`).

Unknown fields are rejected.

## Runtime Environment Variables

Kottos passes the following environment variables to the started process:

- `<port_env>` (default `PORT`): Ephemeral TCP port bound on `127.0.0.1`.
- `KOTTOS_SESSION_ID`: Generated session identifier (`ses_...`).
- `KOTTOS_PROFILE`: Profile `name`.
- `KOTTOS_OVERLAY`: Resolved path passed to `--overlay`, when set.

## CLI Output Contract

All commands (`open`, `status`, `close`, `version`) accept `--request-id <id>` (auto-generated when omitted) and `--json` for structured output.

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
