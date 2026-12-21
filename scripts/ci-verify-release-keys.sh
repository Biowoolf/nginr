#!/bin/sh
# Load GitLab release secrets and prove they can sign, without publishing.
# Never prints key material, passphrases or tokens.
set -eu

die() {
    printf 'ci-verify-release-keys: error: %s\n' "$*" >&2
    exit 2
}

if [ "${CI_DEBUG_TRACE:-}" = "true" ]; then
    die "refusing to load release keys while CI_DEBUG_TRACE is enabled"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "$1 is not in PATH"
}

need_cmd gpg
need_cmd sh

keydir=${NGINR_RELEASE_KEYDIR:-}
if [ -z "$keydir" ]; then
    keydir=$(mktemp -d "${TMPDIR:-/tmp}/nginr-release-keys.XXXXXX")
fi
export NGINR_RELEASE_KEYDIR=$keydir

cleanup() {
    if [ -n "${NGINR_RELEASE_KEYDIR:-}" ] && [ -d "$NGINR_RELEASE_KEYDIR" ]; then
        rm -rf "$NGINR_RELEASE_KEYDIR"
    fi
    if [ -n "${probe_dir:-}" ] && [ -d "$probe_dir" ]; then
        rm -rf "$probe_dir"
    fi
}
trap cleanup EXIT INT TERM

# shellcheck disable=SC2046
eval "$(sh "$script_dir/ci-load-release-keys.sh" load)"

[ -n "${GNUPGHOME:-}" ] || die "loader did not export GNUPGHOME"
[ -d "$GNUPGHOME" ] || die "GNUPGHOME is not a directory"
[ -f "${NGINR_COSIGN_KEY_REF:-}" ] || die "cosign private key file is missing"
[ -f "${NGINR_COSIGN_PUB_REF:-}" ] || die "cosign public key file is missing"
grep -q 'BEGIN ' "$NGINR_COSIGN_KEY_REF" || die "cosign private key is not armored"
grep -q 'BEGIN ' "$NGINR_COSIGN_PUB_REF" || die "cosign public key is not armored"
if grep -q 'ENCRYPTED' "$NGINR_COSIGN_KEY_REF"; then
    [ -f "${NGINR_COSIGN_PASSWORD_FILE:-}" ] || die "cosign password file is missing"
    [ -s "$NGINR_COSIGN_PASSWORD_FILE" ] || die "cosign password file is empty"
fi

listing=$(gpg --homedir "$GNUPGHOME" --batch --list-secret-keys --with-colons)
printf '%s\n' "$listing" | grep -Eq '^sec:' || die "imported GPG home has no secret key"

key_id=${NGINR_DEB_KEY_ID:-}
if [ -z "$key_id" ]; then
    key_id=$(printf '%s\n' "$listing" | awk -F: '/^fpr:/ {print $10; exit}')
fi
[ -n "$key_id" ] || die "cannot determine GPG key id"
export NGINR_DEB_KEY_ID=$key_id
export NGINR_RPM_KEY_ID=${NGINR_RPM_KEY_ID:-$key_id}

probe_dir=$(mktemp -d "${TMPDIR:-/tmp}/nginr-sign-probe.XXXXXX")
probe="$probe_dir/probe.deb"
printf 'nginr-ci-probe\n' > "$probe"
sh "$script_dir/sign-release.sh" deb "$probe"
[ -f "$probe.asc" ] || die "deb probe signature was not written"
gpg --homedir "$GNUPGHOME" --batch --verify "$probe.asc" "$probe" >/dev/null

if command -v docker >/dev/null 2>&1; then
    sh "$script_dir/ci-load-release-keys.sh" docker-login
    docker logout >/dev/null
    printf 'docker hub login: ok\n'
else
    die "docker is not in PATH; cannot verify DOCKERHUB_USER/DOCKERHUB_TOKEN"
fi

if command -v cosign >/dev/null 2>&1; then
    blob="$probe_dir/probe.bin"
    printf 'nginr-ci-cosign-probe\n' > "$blob"
    sh "$script_dir/sign-release.sh" cosign-blob "$blob"
    [ -f "$blob.sigstore.json" ] || die "cosign probe bundle was not written"
    printf 'cosign blob sign: ok\n'
else
    printf 'cosign CLI is not in PATH; key files loaded, blob sign skipped\n'
fi

printf 'gpg key id: %s\n' "$key_id"
printf 'release key check: ok\n'
