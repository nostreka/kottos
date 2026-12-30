#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Package deterministic Nostreka Kottos release artifacts.

Usage:
  scripts/package-release.sh --version <vX.Y.Z> [options]

Options:
  --version <semver>      Release version tag (required, e.g. v0.1.0)
  --commit <sha>          Source commit SHA (default: git rev-parse HEAD)
  --build-date <rfc3339>  UTC build timestamp (default: commit timestamp)
  --source-repo <repo>    Canonical source repository (default: github.com/nostreka/kottos)
  --out-dir <dir>         Output directory (default: ./dist)
  --targets <list>        Comma-separated os/arch targets (default: linux/amd64,linux/arm64)
  --with-source           Also package kottos_<version>_source.tar.gz via git archive
  -h, --help              Show this help
EOF
}

VERSION=""
COMMIT=""
BUILD_DATE=""
SOURCE_REPO="github.com/nostreka/kottos"
OUT_DIR="dist"
TARGETS="linux/amd64,linux/arm64"
WITH_SOURCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --commit)
      COMMIT="${2:-}"
      shift 2
      ;;
    --build-date)
      BUILD_DATE="${2:-}"
      shift 2
      ;;
    --source-repo)
      SOURCE_REPO="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --targets)
      TARGETS="${2:-}"
      shift 2
      ;;
    --with-source)
      WITH_SOURCE=1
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

if [ -z "$VERSION" ]; then
  echo "error: --version is required (e.g. v0.1.0)" >&2
  exit 1
fi

SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$VERSION" =~ $SEMVER_RE ]]; then
  echo "error: --version must be a valid SemVer 2.0.0 tag starting with 'v' (got: $VERSION)" >&2
  exit 1
fi

if [ -z "$COMMIT" ]; then
  COMMIT="$(git rev-parse HEAD)"
fi

if [ -z "$BUILD_DATE" ]; then
  BUILD_DATE="$(TZ=UTC git show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD)"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PROTOCOL_VERSION="$(sed -n 's/^const ProtocolVersion = \([0-9][0-9]*\).*/\1/p' internal/buildinfo/buildinfo.go | head -n 1)"
PROFILE_VERSION="$(sed -n 's/^const SupportedVersion = \([0-9][0-9]*\).*/\1/p' internal/profile/profile.go | head -n 1)"
if [ -z "$PROTOCOL_VERSION" ] || [ -z "$PROFILE_VERSION" ]; then
  echo "error: failed to read protocol/profile version constants from source" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kottos-package.XXXXXX")"
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT INT TERM

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

LDFLAGS="-s -w"
LDFLAGS="$LDFLAGS -X github.com/nostreka/kottos/internal/buildinfo.Version=$VERSION"
LDFLAGS="$LDFLAGS -X github.com/nostreka/kottos/internal/buildinfo.Commit=$COMMIT"
LDFLAGS="$LDFLAGS -X github.com/nostreka/kottos/internal/buildinfo.BuildDate=$BUILD_DATE"
LDFLAGS="$LDFLAGS -X github.com/nostreka/kottos/internal/buildinfo.SourceRepo=$SOURCE_REPO"
LDFLAGS="$LDFLAGS -X github.com/nostreka/kottos/internal/cli.Version=$VERSION"

HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"

ARTIFACTS=()
IFS=',' read -r -a TARGET_LIST <<< "$TARGETS"
for target in "${TARGET_LIST[@]}"; do
  goos="${target%/*}"
  goarch="${target#*/}"
  if [ -z "$goos" ] || [ -z "$goarch" ] || [ "$goos" = "$target" ]; then
    echo "error: invalid target '$target' (expected os/arch)" >&2
    exit 1
  fi

  pkg_dir="$STAGE_DIR/${goos}_${goarch}"
  mkdir -p "$pkg_dir"

  echo "Building kottos $VERSION for ${goos}/${goarch}..."
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "$pkg_dir/kottos" ./cmd/kottos

  if [ "$goos" = "$HOST_OS" ] && [ "$goarch" = "$HOST_ARCH" ]; then
    "$pkg_dir/kottos" version --require-protocol "$PROTOCOL_VERSION" --json > "$STAGE_DIR/version.json"
    grep -Fq "\"version\": \"$VERSION\"" "$STAGE_DIR/version.json"
    grep -Fq "\"commit\": \"$COMMIT\"" "$STAGE_DIR/version.json"
    grep -Fq "\"source_repo\": \"$SOURCE_REPO\"" "$STAGE_DIR/version.json"
  fi

  cp LICENSE README.md "$pkg_dir/"

  archive="kottos_${VERSION}_${goos}_${goarch}.tar.gz"
  tar --sort=name \
      --mtime="$BUILD_DATE" \
      --owner=0 --group=0 --numeric-owner \
      -C "$pkg_dir" -cf - kottos LICENSE README.md \
    | gzip -n > "$OUT_ABS/$archive"

  ARTIFACTS+=("$archive")
done

if [ "$WITH_SOURCE" -eq 1 ]; then
  src_archive="kottos_${VERSION}_source.tar.gz"
  echo "Packaging source archive $src_archive..."
  git archive --prefix="kottos-${VERSION}/" --format=tar HEAD | gzip -n > "$OUT_ABS/$src_archive"
  ARTIFACTS+=("$src_archive")
fi

(
  cd "$OUT_ABS"
  printf '%s\n' "${ARTIFACTS[@]}" | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
  sha256sum -c SHA256SUMS
)

{
  printf '{\n'
  printf '  "version": "%s",\n' "$VERSION"
  printf '  "commit": "%s",\n' "$COMMIT"
  printf '  "build_date": "%s",\n' "$BUILD_DATE"
  printf '  "source_repo": "%s",\n' "$SOURCE_REPO"
  printf '  "protocol_version": %s,\n' "$PROTOCOL_VERSION"
  printf '  "profile_version": %s,\n' "$PROFILE_VERSION"
  printf '  "artifacts": {\n'
  sorted_artifacts=()
  while IFS= read -r line; do
    sorted_artifacts+=("$line")
  done < <(printf '%s\n' "${ARTIFACTS[@]}" | LC_ALL=C sort)
  total="${#sorted_artifacts[@]}"
  idx=0
  for file in "${sorted_artifacts[@]}"; do
    idx=$((idx + 1))
    hash="$(sha256sum "$OUT_ABS/$file" | awk '{print $1}')"
    size="$(wc -c < "$OUT_ABS/$file" | tr -d ' ')"
    comma=","
    if [ "$idx" -eq "$total" ]; then
      comma=""
    fi
    printf '    "%s": {"sha256": "%s", "size_bytes": %s}%s\n' "$file" "$hash" "$size" "$comma"
  done
  printf '  }\n'
  printf '}\n'
} > "$OUT_ABS/release-manifest.json"

echo "Packaged release $VERSION into $OUT_ABS"
