#!/bin/sh
# Build the nginr release OCI image from Dockerfile.release.
# POSIX sh: no bash-specific features are required.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/build-oci.sh [options]

Builds linux/amd64 by default and loads it into the local Docker daemon.

Options:
  -t, --tag TAG          image tag (default: nginr:dev)
  -v, --version VERSION  image version label (default: Cargo.toml package version)
  -c, --commit COMMIT    source revision, 7..64 hex chars (default: git HEAD)
  -a, --arch ARCH        amd64 or arm64 for a single-platform build (default: amd64)
      --multiarch        build linux/amd64,linux/arm64; requires --push
      --push             push instead of loading into the local Docker daemon
      --attest           add BuildKit SBOM/provenance; requires --push
      --builder NAME     use/create this buildx builder for multiarch/attest
                         (default builder: nginr-oci-builder)
  -h, --help             show this help

No registry credentials or signing keys are read or stored here. Run
`docker login` yourself before using --push, and see packaging/oci/README.md
for digest pinning, verification and cosign examples.
EOF
}

tag="nginr:dev"
version=""
commit=""
arch="amd64"
multiarch=0
push=0
attest=0
builder=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        -t|--tag)
            [ "$#" -ge 2 ] || { echo "error: $1 needs a value" >&2; exit 2; }
            tag=$2; shift 2 ;;
        -v|--version)
            [ "$#" -ge 2 ] || { echo "error: $1 needs a value" >&2; exit 2; }
            version=$2; shift 2 ;;
        -c|--commit)
            [ "$#" -ge 2 ] || { echo "error: $1 needs a value" >&2; exit 2; }
            commit=$2; shift 2 ;;
        -a|--arch)
            [ "$#" -ge 2 ] || { echo "error: $1 needs a value" >&2; exit 2; }
            arch=$2; shift 2 ;;
        --multiarch) multiarch=1; shift ;;
        --push) push=1; shift ;;
        --attest) attest=1; shift ;;
        --builder)
            [ "$#" -ge 2 ] || { echo "error: $1 needs a value" >&2; exit 2; }
            builder=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$arch" in
    amd64|arm64) ;;
    *) echo "error: --arch must be amd64 or arm64" >&2; exit 2 ;;
esac
if [ -z "$tag" ]; then
    echo "error: --tag must not be empty" >&2
    exit 2
fi
if [ "$multiarch" -eq 1 ] && [ "$push" -ne 1 ]; then
    echo "error: --multiarch requires --push: buildx cannot load a multi-platform manifest into the local Docker image store" >&2
    exit 2
fi
if [ "$attest" -eq 1 ] && [ "$push" -ne 1 ]; then
    echo "error: --attest requires --push in this script: local --load attestation support depends on the Docker/Buildx driver" >&2
    exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ ! -f "$root/Dockerfile.release" ]; then
    echo "error: $root/Dockerfile.release was not found" >&2
    exit 1
fi
command -v docker >/dev/null 2>&1 || { echo "error: docker CLI was not found in PATH" >&2; exit 1; }

if [ -z "$version" ]; then
    version=$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*$/\1/p' "$root/Cargo.toml" | head -n 1)
    if [ -z "$version" ]; then
        echo "error: could not read the package version from Cargo.toml; pass --version" >&2
        exit 1
    fi
fi
case "$version" in
    *[!0-9A-Za-z.+-]*|'')
        echo "error: --version must be a SemVer string such as 0.1.0 or 0.1.0-rc.1" >&2
        exit 2 ;;
esac

if [ -z "$commit" ]; then
    commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || true)
    if [ -z "$commit" ]; then
        echo "error: could not detect the git commit; pass --commit with 7..64 hexadecimal characters" >&2
        exit 1
    fi
fi
commit=$(printf '%s' "$commit" | tr 'A-F' 'a-f')
case "$commit" in
    *[!0-9a-f]*|'')
        echo "error: --commit must contain 7..64 hexadecimal characters" >&2
        exit 2 ;;
esac
if [ "${#commit}" -lt 7 ] || [ "${#commit}" -gt 64 ]; then
    echo "error: --commit must contain 7..64 hexadecimal characters" >&2
    exit 2
fi

if [ "$multiarch" -eq 1 ]; then
    platforms="linux/amd64,linux/arm64"
else
    platforms="linux/$arch"
fi

auto_builder=0
if [ -z "$builder" ] && { [ "$multiarch" -eq 1 ] || [ "$attest" -eq 1 ]; }; then
    # The default "docker" driver cannot export multiple platforms or
    # attestations. Reuse one named docker-container builder for releases.
    builder="nginr-oci-builder"
    auto_builder=1
fi
if [ -n "$builder" ]; then
    if ! docker buildx inspect "$builder" >/dev/null 2>&1; then
        if [ "$auto_builder" -ne 1 ]; then
            echo "error: buildx builder '$builder' does not exist; create it or omit --builder" >&2
            exit 1
        fi
        docker buildx create --name "$builder" --driver docker-container --bootstrap
    else
        docker buildx inspect --bootstrap "$builder" >/dev/null
    fi
fi

printf '%s\n' "+ docker buildx build (version=$version commit=$commit platforms=$platforms tag=$tag)"
set -- buildx build \
    --platform "$platforms" \
    --file Dockerfile.release \
    --tag "$tag" \
    --build-arg "VERSION=$version" \
    --build-arg "NGINR_BUILD_COMMIT=$commit"
if [ -n "$builder" ]; then
    set -- "$@" --builder "$builder"
fi
if [ "$push" -eq 1 ]; then
    set -- "$@" --push
else
    set -- "$@" --load
fi
if [ "$attest" -eq 1 ]; then
    set -- "$@" --sbom=true --provenance=mode=max
fi
set -- "$@" .

cd "$root"
exec docker "$@"
