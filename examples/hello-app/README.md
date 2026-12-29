# hello-app example

A standalone local HTTP server that demonstrates the `open -> status -> close` lifecycle in Nostreka Kottos without any external services or private infrastructure.

## Run

From the repository root:

```sh
go build -o kottos ./cmd/kottos

./kottos open examples/hello-app/kottos.profile.json --request-id req-demo-1
./kottos status --json
# Visit or curl the reported endpoint, e.g. http://127.0.0.1:<port>/
./kottos close <session-id>
```

You can also open the example by profile name from the repository root:

```sh
./kottos open hello-app
```
