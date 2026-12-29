# Nostreka Kottos

*A hundred hands for your agents.*

Kottos is a project for running coding agents and CI jobs in reproducible
environments. The first use case is checking a fix against a released application
without changing the developer's own installation.

## First milestone

An agent should be able to start two isolated copies of the same application,
apply a local change to one, and run the same regression test against both.
It should be able to collect the results and close both copies, even if a test
fails.

The initial design uses a single Go executable and SQLite. A local example
will work without a hosted account, a private network or a model provider.

## Status

The project is at the repository setup stage. The CLI is under development.
There is no installable release yet.

See [Contributing](CONTRIBUTING.md) for the development and review process.

## License

[MIT](LICENSE)
