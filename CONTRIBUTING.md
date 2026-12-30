# Contributing to Nostreka Kottos

Use English for code, documentation and pull requests. Start a branch from
`main` and open a pull request describing the user-visible result, how to
reproduce it and what you tested. Wait for review and successful checks
before merging.

Keep the CLI, API, worker and example profiles usable outside any particular
installation. Use public fixtures and synthetic data. Keep site configuration,
internal addresses and credentials out of examples, logs and test artifacts.

## Go checks

Once the Go module is in place, run these checks from the repository root
with the Go version specified in `go.mod`.

```sh
go test ./...
go vet ./...
go build ./...
```

Set `KOTTOS_TEST_FS` to a directory on a file system that nothing else uses to
also compare the space that `kottos image gc` reports with the real free space.

The tests of `--host` start their own sshd as the current user on a loopback
port and need `sshd`, `bwrap` and `nsenter`. They are skipped when one is
missing. Set `KOTTOS_TEST_SSH=require` to make them fail instead, as CI does.

`internal/cli/failures_test.go` runs parallel copies with different data, kills
the caller and the parts of an environment, and lets leases run out. It uses
only synthetic projects and state directories of its own:

```sh
go test ./internal/cli -run 'TestParallelCopies|TestKilled|TestLease|TestStop|TestHost' -v
```

For changes to the environment lifecycle, exercise cancellation, cleanup
and failure as well as successful runs. Verify that closing one environment
leaves other sessions intact.

## Releases

Kottos uses semantic versioning and GitHub Releases published exclusively by
`.github/workflows/release.yml` on SemVer tags. Merging a pull request does not
publish a release. See [docs/releasing.md](docs/releasing.md).
