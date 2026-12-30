# Releases and Distribution

Public releases of **Nostreka Kottos** are built and published exclusively through GitHub Actions (`.github/workflows/release.yml`) to GitHub Releases. Merging a pull request into `main` never publishes a release.

## Release Artifacts

Each SemVer tag (`vX.Y.Z` or prerelease `vX.Y.Z-...`) publishes:

- `kottos_<version>_linux_amd64.tar.gz` — static Linux amd64 binary (`CGO_ENABLED=0`), `LICENSE`, and `README.md`
- `kottos_<version>_linux_arm64.tar.gz` — static Linux arm64 binary (`CGO_ENABLED=0`), `LICENSE`, and `README.md`
- `kottos_<version>_source.tar.gz` — tagged source archive
- `SHA256SUMS` — SHA-256 checksums for all archives
- `release-manifest.json` — release version, source commit, build timestamp, canonical repository, protocol and profile versions, and artifact digests
- GitHub SLSA build provenance attestations for every archive and `SHA256SUMS`

## Installing a Verified Release

Use `scripts/install.sh` on Linux to download, verify, and atomically install a pinned version:

```sh
./scripts/install.sh \
  --version v0.1.0 \
  --expected-protocol 1 \
  --verify-attestation require \
  --install-dir ~/.local/bin
```

The installer:

1. Downloads the platform archive, `SHA256SUMS`, and `release-manifest.json` into a temporary directory that is cleaned up on exit or interruption (`SIGINT`/`SIGTERM`).
2. Verifies the archive SHA-256 against `SHA256SUMS` and `release-manifest.json`. Modified or corrupted packages are rejected before extraction.
3. Verifies GitHub build provenance attestations with `gh attestation verify` against `nostreka/kottos` and `.github/workflows/release.yml`.
4. Extracts `kottos` into the temporary directory and runs `kottos version --require-protocol <n> --json` to confirm protocol compatibility, version, source repository (`github.com/nostreka/kottos`), and commit identity.
5. Atomically replaces `<install-dir>/kottos` only after every check succeeds.

To verify without installing, pass `--verify-only`. To test against a local packaged directory (for example in offline or CI checks), pass `--from-dir <dir>`.

### Manual Verification

```sh
sha256sum -c SHA256SUMS
gh attestation verify kottos_v0.1.0_linux_amd64.tar.gz \
  --repo nostreka/kottos \
  --signer-workflow nostreka/kottos/.github/workflows/release.yml
tar -xzf kottos_v0.1.0_linux_amd64.tar.gz kottos
./kottos version --require-protocol 1 --json
```

### Rollback

Because releases are pinned by SemVer tag and installed atomically, rolling back to a previous version installs the older tag with the same verification steps:

```sh
./scripts/install.sh --version v0.1.0 --expected-protocol 1 --verify-attestation require
```

## Cutting a Release

1. Confirm `main` is green in GitHub Actions (`CI` workflow).
2. Create and push an annotated SemVer tag on that commit:

```sh
git tag -a v0.1.0 -m "Nostreka Kottos v0.1.0"
git push origin v0.1.0
```

3. `.github/workflows/release.yml` runs the test suite, builds deterministic release archives with `scripts/package-release.sh`, signs GitHub build provenance attestations, creates the GitHub Release (`v0.*` and prerelease tags are marked as prereleases), and runs the `verify` job on a clean Linux runner without a Go toolchain.
