#!/bin/sh
# Provide the pinned nFPM binary for package jobs.
# Download from GitHub first and check SHA-256. If the download fails, use
# the vendored tarball, then a hash-checked cache. When GitLab variable
# github_token is set, send it as a Bearer header and never print it.
# Does not publish and does not print secrets.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/ci-fetch-nfpm.sh <dest-dir>

Download nFPM NGINR_NFPM_VERSION (default 2.49.2) from GitHub, check
NGINR_NFPM_SHA256 and extract nfpm into dest-dir. If GitHub is unavailable,
use packaging/vendor or a matching cache. Optional github_token or
GITHUB_TOKEN authenticates the GitHub download.
EOF
}

die() {
    printf 'ci-fetch-nfpm: error: %s\n' "$*" >&2
    exit 2
}

command_name=${1:-}
case "$command_name" in
    -h|--help)
        usage
        exit 0
        ;;
    "")
        usage >&2
        exit 2
        ;;
esac

dest=$command_name
version=${NGINR_NFPM_VERSION:-2.49.2}
sha256=${NGINR_NFPM_SHA256:-494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15}
url=${NGINR_NFPM_URL:-https://github.com/goreleaser/nfpm/releases/download/v${version}/nfpm_${version}_Linux_x86_64.tar.gz}
archive_name="nfpm_${version}_Linux_x86_64.tar.gz"

github_auth=${github_token:-${GITHUB_TOKEN:-}}
if [ -n "$github_auth" ] && [ "${CI_DEBUG_TRACE:-}" = "true" ]; then
    die "refusing to download with github_token while CI_DEBUG_TRACE is enabled"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)

if [ "${NGINR_NFPM_VENDOR+set}" = set ]; then
    vendor_file=$NGINR_NFPM_VENDOR
else
    vendor_file=$repo_root/packaging/vendor/$archive_name
fi

if [ -n "${NGINR_NFPM_CACHE:-}" ]; then
    cache_dir=$NGINR_NFPM_CACHE
elif [ -n "${CI_PROJECT_DIR:-}" ]; then
    cache_dir=$CI_PROJECT_DIR/.cache/nfpm
elif [ -n "${HOME:-}" ]; then
    cache_dir=$HOME/.cache/nginr-nfpm
else
    cache_dir=.cache/nfpm
fi
home_cache=""
if [ -n "${HOME:-}" ]; then
    home_cache=$HOME/.cache/nginr-nfpm
fi

command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

mkdir -p "$dest" "$cache_dir"
cached=$cache_dir/$archive_name
partial=$cache_dir/$archive_name.part
source_archive=""
curl_config=""

cleanup_curl_config() {
    if [ -n "$curl_config" ]; then
        rm -f "$curl_config"
        curl_config=""
    fi
}

trap cleanup_curl_config EXIT

hash_ok() {
    file=$1
    [ -f "$file" ] || return 1
    printf '%s  %s\n' "$sha256" "$file" | sha256sum -c --status
}

prepare_curl_config() {
    [ -n "$github_auth" ] || return 0
    curl_config=$(mktemp "${TMPDIR:-/tmp}/nginr-nfpm-curl.XXXXXX")
    chmod 600 "$curl_config"
    # Keep the token out of curl argv and the job log.
    printf 'header = "Authorization: Bearer %s"\n' "$github_auth" > "$curl_config"
}

download_once() {
    family=$1
    # family is empty or -4. curl retries TLS and connect failures.
    # shellcheck disable=SC2086
    if [ -n "$curl_config" ]; then
        curl $family -fsSL \
            --config "$curl_config" \
            --retry 5 \
            --retry-delay 2 \
            --retry-all-errors \
            --connect-timeout 20 \
            --max-time 180 \
            -o "$partial" \
            "$url"
    else
        curl $family -fsSL \
            --retry 5 \
            --retry-delay 2 \
            --retry-all-errors \
            --connect-timeout 20 \
            --max-time 180 \
            -o "$partial" \
            "$url"
    fi
}

use_fallback() {
    if [ -n "$vendor_file" ] && [ "$vendor_file" != none ] && hash_ok "$vendor_file"; then
        source_archive=$vendor_file
        printf 'ci-fetch-nfpm: GitHub unavailable, using vendored %s\n' "$archive_name"
        return 0
    fi
    if hash_ok "$cached"; then
        source_archive=$cached
        printf 'ci-fetch-nfpm: GitHub unavailable, using cached %s\n' "$archive_name"
        return 0
    fi
    if [ -n "$home_cache" ] && [ "$home_cache" != "$cache_dir" ] && hash_ok "$home_cache/$archive_name"; then
        cp "$home_cache/$archive_name" "$cached"
        source_archive=$cached
        printf 'ci-fetch-nfpm: GitHub unavailable, using cached %s\n' "$archive_name"
        return 0
    fi
    return 1
}

downloaded=0
if command -v curl >/dev/null 2>&1; then
    rm -f "$partial"
    prepare_curl_config
    if download_once -4 || download_once ""; then
        if hash_ok "$partial"; then
            mv -f "$partial" "$cached"
            if [ -n "$home_cache" ] && [ "$home_cache" != "$cache_dir" ]; then
                mkdir -p "$home_cache"
                cp "$cached" "$home_cache/$archive_name"
            fi
            source_archive=$cached
            downloaded=1
            printf 'ci-fetch-nfpm: downloaded %s\n' "$archive_name"
        else
            rm -f "$partial"
            die "nFPM tarball SHA-256 does not match NGINR_NFPM_SHA256"
        fi
    else
        rm -f "$partial"
    fi
    cleanup_curl_config
fi

if [ "$downloaded" -eq 0 ]; then
    use_fallback || die "cannot download nFPM $version from GitHub and no matching vendor or cache is available"
fi

tar -xzf "$source_archive" -C "$dest" nfpm
[ -f "$dest/nfpm" ] || die "nFPM archive did not contain nfpm"
chmod 755 "$dest/nfpm"
printf 'ci-fetch-nfpm: ready %s\n' "$dest/nfpm"
