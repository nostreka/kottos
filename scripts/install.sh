#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Verify and install a public Nostreka Kottos release on Linux.

Usage:
  scripts/install.sh --version <vX.Y.Z> [options]

Options:
  --version <vX.Y.Z>            Release version tag to install (required unless --latest)
  --latest                      Resolve the latest GitHub release tag (remote mode only)
  --repo <owner/name>           GitHub repository (default: nostreka/kottos)
  --arch <amd64|arm64>          Target CPU architecture (default: auto-detected)
  --install-dir <dir>           Destination directory for kottos (default: ~/.local/bin)
  --expected-protocol <n>       Required protocol version (default: 1)
  --expected-commit <sha>       Optional expected commit SHA
  --from-dir <dir>              Verify and install from a local release directory
  --verify-attestation <mode>   Provenance verification: auto, require, or skip (default: auto)
  --verify-only                 Verify package and binary without installing
  -h, --help                    Show this help
EOF
}

VERSION=""
USE_LATEST=0
REPO="nostreka/kottos"
ARCH=""
INSTALL_DIR="${HOME}/.local/bin"
EXPECTED_PROTOCOL="1"
EXPECTED_COMMIT=""
FROM_DIR=""
VERIFY_ATTESTATION="auto"
VERIFY_ONLY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --latest)
      USE_LATEST=1
      shift
      ;;
    --repo)
      REPO="${2:-}"
      shift 2
      ;;
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --expected-protocol)
      EXPECTED_PROTOCOL="${2:-}"
      shift 2
      ;;
    --expected-commit)
      EXPECTED_COMMIT="${2:-}"
      shift 2
      ;;
    --from-dir)
      FROM_DIR="${2:-}"
      shift 2
      ;;
    --verify-attestation)
      VERIFY_ATTESTATION="${2:-}"
      shift 2
      ;;
    --verify-only)
      VERIFY_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$VERIFY_ATTESTATION" in
  auto|require|skip) ;;
  *)
    echo "error: --verify-attestation must be auto, require, or skip (got: $VERIFY_ATTESTATION)" >&2
    exit 1
    ;;
esac

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "error: --repo must be in owner/name format (got: $REPO)" >&2
  exit 1
fi

if ! [[ "$EXPECTED_PROTOCOL" =~ ^[0-9]+$ ]] || [ "$EXPECTED_PROTOCOL" -lt 1 ]; then
  echo "error: --expected-protocol must be a positive integer (got: $EXPECTED_PROTOCOL)" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [ "$OS" != "linux" ]; then
  echo "error: Nostreka Kottos releases currently support Linux only (detected: $OS)" >&2
  exit 1
fi

if [ -z "$ARCH" ]; then
  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      echo "error: unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
fi

if [ -z "$VERSION" ] && [ "$USE_LATEST" -eq 1 ]; then
  if [ -n "$FROM_DIR" ]; then
    echo "error: --latest cannot be combined with --from-dir" >&2
    exit 1
  fi
  VERSION="$(curl --fail --silent --show-error --location \
    "https://api.github.com/repos/${REPO}/releases/latest" \
    | awk -F'"' '/"tag_name"[[:space:]]*:/ {print $4; exit}')"
  if [ -z "$VERSION" ]; then
    echo "error: failed to resolve latest release tag for ${REPO}" >&2
    exit 1
  fi
fi

if [ -z "$VERSION" ]; then
  echo "error: --version <vX.Y.Z> or --latest is required" >&2
  exit 1
fi

SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$VERSION" =~ $SEMVER_RE ]]; then
  echo "error: version must be a valid SemVer 2.0.0 tag starting with 'v' (got: $VERSION)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kottos-install.XXXXXX")"
STAGED_TARGET=""
cleanup() {
  if [ -n "$STAGED_TARGET" ] && [ -e "$STAGED_TARGET" ]; then
    rm -f "$STAGED_TARGET"
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

ARCHIVE="kottos_${VERSION}_linux_${ARCH}.tar.gz"

if [ -n "$FROM_DIR" ]; then
  for required in "$ARCHIVE" "SHA256SUMS" "release-manifest.json"; do
    if [ ! -f "$FROM_DIR/$required" ]; then
      echo "error: missing $required in $FROM_DIR" >&2
      exit 1
    fi
    cp "$FROM_DIR/$required" "$TMP_DIR/$required"
  done
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  for required in "$ARCHIVE" "SHA256SUMS" "release-manifest.json"; do
    curl --fail --location --silent --show-error --retry 3 \
      --output "$TMP_DIR/$required" "${BASE_URL}/${required}"
  done
fi

# Verify archive checksum against SHA256SUMS.
CHECKSUM_LINE="$(awk -v file="$ARCHIVE" '$2 == file || $2 == ("*" file) {print; exit}' "$TMP_DIR/SHA256SUMS")"
if [ -z "$CHECKSUM_LINE" ]; then
  echo "error: archive $ARCHIVE not found in SHA256SUMS" >&2
  exit 1
fi
printf '%s\n' "$CHECKSUM_LINE" > "$TMP_DIR/archive.sha256"
if ! (cd "$TMP_DIR" && sha256sum -c archive.sha256 >/dev/null 2>&1); then
  echo "error: checksum verification failed for $ARCHIVE (package may be corrupted or modified)" >&2
  exit 1
fi

ACTUAL_ARCHIVE_SHA="$(sha256sum "$TMP_DIR/$ARCHIVE" | awk '{print $1}')"

# Strictly verify release-manifest.json before attestations or binary execution.
MANIFEST_SHA="$(grep -F "\"$ARCHIVE\"" "$TMP_DIR/release-manifest.json" | sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{64\}\)".*/\1/p' | head -n 1)"
if [ -z "$MANIFEST_SHA" ]; then
  echo "error: release-manifest.json is missing a valid sha256 entry for $ARCHIVE" >&2
  exit 1
fi
if [ "$MANIFEST_SHA" != "$ACTUAL_ARCHIVE_SHA" ]; then
  echo "error: release-manifest.json hash mismatch for $ARCHIVE (expected $MANIFEST_SHA, got $ACTUAL_ARCHIVE_SHA)" >&2
  exit 1
fi
MANIFEST_COMMIT="$(sed -n 's/^[[:space:]]*"commit"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{40\}\)".*/\1/p' "$TMP_DIR/release-manifest.json" | head -n 1)"
if [ -z "$MANIFEST_COMMIT" ]; then
  echo "error: release-manifest.json is missing a valid 40-character commit SHA" >&2
  exit 1
fi
MANIFEST_VERSION="$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_DIR/release-manifest.json" | head -n 1)"
if [ "$MANIFEST_VERSION" != "$VERSION" ]; then
  echo "error: release-manifest.json version mismatch (expected $VERSION, got ${MANIFEST_VERSION:-<empty>})" >&2
  exit 1
fi
MANIFEST_SOURCE_REPO="$(sed -n 's/^[[:space:]]*"source_repo"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_DIR/release-manifest.json" | head -n 1)"
if [ "$MANIFEST_SOURCE_REPO" != "github.com/${REPO}" ]; then
  echo "error: release-manifest.json source_repo mismatch (expected github.com/${REPO}, got ${MANIFEST_SOURCE_REPO:-<empty>})" >&2
  exit 1
fi

# Verify GitHub build provenance attestation when enabled.
should_verify_attestation=0
if [ "$VERIFY_ATTESTATION" = "require" ]; then
  should_verify_attestation=1
elif [ "$VERIFY_ATTESTATION" = "auto" ] && [ -z "$FROM_DIR" ]; then
  if command -v gh >/dev/null 2>&1; then
    should_verify_attestation=1
  else
    echo "warning: gh CLI not found; skipping GitHub build provenance attestation (use --verify-attestation require to enforce)" >&2
  fi
fi

if [ "$should_verify_attestation" -eq 1 ]; then
  if ! command -v gh >/dev/null 2>&1; then
    echo "error: gh CLI is required for provenance verification (--verify-attestation require)" >&2
    exit 1
  fi
  gh attestation verify "$TMP_DIR/$ARCHIVE" \
    --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/release.yml" >/dev/null
  gh attestation verify "$TMP_DIR/SHA256SUMS" \
    --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/release.yml" >/dev/null
  gh attestation verify "$TMP_DIR/release-manifest.json" \
    --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/release.yml" >/dev/null
fi

# Extract only the kottos binary into the temporary directory.
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" kottos
chmod 0755 "$TMP_DIR/kottos"

# Verify protocol compatibility and source identity via the extracted binary.
if ! VERSION_JSON="$("$TMP_DIR/kottos" version --require-protocol "$EXPECTED_PROTOCOL" --json 2>&1)"; then
  echo "error: binary failed protocol compatibility check (required protocol v${EXPECTED_PROTOCOL}):" >&2
  echo "$VERSION_JSON" >&2
  exit 1
fi

json_string_field() {
  local key="$1"
  printf '%s\n' "$VERSION_JSON" | sed -n "s/^[[:space:]]*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

BIN_VERSION="$(json_string_field version)"
BIN_COMMIT="$(json_string_field commit)"
BIN_SOURCE_REPO="$(json_string_field source_repo)"
EXPECTED_SOURCE_REPO="github.com/${REPO}"

if [ "$BIN_VERSION" != "$VERSION" ]; then
  echo "error: binary version mismatch (expected $VERSION, got $BIN_VERSION)" >&2
  exit 1
fi

if [ "$BIN_SOURCE_REPO" != "$EXPECTED_SOURCE_REPO" ]; then
  echo "error: binary source_repo mismatch (expected $EXPECTED_SOURCE_REPO, got $BIN_SOURCE_REPO)" >&2
  exit 1
fi

if [ -z "$BIN_COMMIT" ] || [ "$BIN_COMMIT" = "unknown" ]; then
  echo "error: binary does not report a valid source commit" >&2
  exit 1
fi

if [ -n "$MANIFEST_COMMIT" ] && [ "$BIN_COMMIT" != "$MANIFEST_COMMIT" ]; then
  echo "error: binary commit mismatch against release-manifest.json (expected $MANIFEST_COMMIT, got $BIN_COMMIT)" >&2
  exit 1
fi

if [ -n "$EXPECTED_COMMIT" ] && [ "$BIN_COMMIT" != "$EXPECTED_COMMIT" ]; then
  echo "error: binary commit mismatch (expected $EXPECTED_COMMIT, got $BIN_COMMIT)" >&2
  exit 1
fi

BIN_SHA256="$(sha256sum "$TMP_DIR/kottos" | awk '{print $1}')"

if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "Verified Nostreka Kottos ${BIN_VERSION} (${BIN_SOURCE_REPO}@${BIN_COMMIT}, protocol v${EXPECTED_PROTOCOL}, binary sha256=${BIN_SHA256})"
  exit 0
fi

mkdir -p "$INSTALL_DIR"
STAGED_TARGET="${INSTALL_DIR}/.kottos.tmp.$$"
install -m 0755 "$TMP_DIR/kottos" "$STAGED_TARGET"
mv -f "$STAGED_TARGET" "${INSTALL_DIR}/kottos"
STAGED_TARGET=""

echo "Installed Nostreka Kottos ${BIN_VERSION} to ${INSTALL_DIR}/kottos"
echo "  source:   ${BIN_SOURCE_REPO}@${BIN_COMMIT}"
echo "  protocol: v${EXPECTED_PROTOCOL}"
echo "  sha256:   ${BIN_SHA256}"
