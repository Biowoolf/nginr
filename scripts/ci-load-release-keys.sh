#!/bin/sh
# Materialize GitLab CI release secrets into a directory outside the checkout.
# Never prints key material, passphrases or tokens.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/ci-load-release-keys.sh [load|docker-login]

load (default)
  Read GitLab variables and write key files outside this repository.
  Prints only export lines for GNUPGHOME, NGINR_COSIGN_KEY_REF,
  NGINR_COSIGN_PUB_REF and, when a cosign password is present,
  NGINR_COSIGN_PASSWORD_FILE. Each secret may be a file path or raw
  armored text. A single-line Base64 encoding is accepted only when
  the value has no armor header.

  Required:
    NGINR_GPG_PRIVATE_KEY
    NGINR_COSIGN_KEY
    NGINR_COSIGN_PUB
  Required for the release key:
    NGINR_GPG_PASSPHRASE   value, or a GitLab File path to that value
  Required when the cosign key is encrypted:
    NGINR_COSIGN_PASSWORD  value, or a GitLab File path to that value
  Optional:
    NGINR_RELEASE_KEYDIR   existing or new directory outside the checkout

docker-login
  docker login to Docker Hub with DOCKERHUB_USER and DOCKERHUB_TOKEN.
  The token is passed on stdin and is not printed.
EOF
}

die() {
    printf 'ci-load-release-keys: error: %s\n' "$*" >&2
    exit 2
}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)

check_outside_repo() {
    case "$1" in
        "$repo_root"|"$repo_root"/*)
            die "$2 resolves inside the repository ($repo_root); use a path outside the checkout"
            ;;
    esac
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "$1 is not in PATH"
}

# Read a named release secret without eval, so raw armored text keeps
# spaces and real newlines. GitHub environment secrets are stored this way.
secret_value() {
    case "$1" in
        NGINR_GPG_PRIVATE_KEY) printf '%s' "${NGINR_GPG_PRIVATE_KEY-}" ;;
        NGINR_COSIGN_KEY) printf '%s' "${NGINR_COSIGN_KEY-}" ;;
        NGINR_COSIGN_PUB) printf '%s' "${NGINR_COSIGN_PUB-}" ;;
        *) die "unknown secret name" ;;
    esac
}

# A one-line secret may store armor newlines as the two characters \ and n.
expand_literal_newlines() {
    _file=$1
    grep -q 'BEGIN ' "$_file" || return 0
    awk 'NR==2 { found=1 } END { exit !found }' "$_file" && return 0
    grep -qF '\n' "$_file" || return 0
    awk '{ gsub(/\\r/, ""); gsub(/\\n/, "\n"); print }' "$_file" > "$_file.expanded"
    mv "$_file.expanded" "$_file"
}

# Copy a secret into dest. Accepts a file path or raw armored text.
# Base64 is used only when the value has no armor header.
materialize_secret() {
    _name=$1
    _dest=$2
    _val=$(secret_value "$_name")
    [ -n "$_val" ] || die "$_name is required"
    _src="$_dest.src"
    if [ -f "$_val" ]; then
        cat -- "$_val" > "$_src"
    else
        printf '%s\n' "$_val" > "$_src"
    fi
    expand_literal_newlines "$_src"
    if grep -q 'BEGIN ' "$_src"; then
        tr -d '\r' < "$_src" > "$_dest"
    else
        tr -d '\r\n\t ' < "$_src" | base64 -d > "$_dest" ||
            die "$_name is not a key file or armored text"
        grep -q 'BEGIN ' "$_dest" ||
            die "$_name is not armored key material"
    fi
    chmod 600 "$_dest"
    rm -f "$_src"
}

unlock_imported_key_with() {
    _dir=$1
    _home=$2
    _pass=$3
    gpgconf --homedir "$_home" --kill gpg-agent >/dev/null 2>&1 || true
    gpg --homedir "$_home" --batch --yes --pinentry-mode loopback \
        --passphrase-file "$_pass" --detach-sign \
        --output "$_dir/passphrase-probe.sig" "$_dir/passphrase-probe" \
        >/dev/null 2>"$_dir/passphrase-probe.err"
}

unlock_imported_key() {
    unlock_imported_key_with "$1" "$2" "$1/gpg-passphrase"
}

# GitLab may store the passphrase as a Variable or as a File path.
resolve_secret_text() {
    _val=$1
    if [ -f "$_val" ]; then
        tr -d '\r' < "$_val" | awk 'NR==1 { sub(/\n$/, ""); printf "%s", $0 }'
    else
        printf '%s' "$_val" | tr -d '\r\n'
    fi
}

resolve_passphrase() {
    _val=${NGINR_GPG_PASSPHRASE:-}
    [ -n "$_val" ] || die "NGINR_GPG_PASSPHRASE is required to unlock the release key"
    resolve_secret_text "$_val"
}

resolve_cosign_password() {
    _val=${NGINR_COSIGN_PASSWORD:-}
    [ -n "$_val" ] || die "NGINR_COSIGN_PASSWORD is required to unlock the encrypted cosign key"
    resolve_secret_text "$_val"
}

load_keys() {
    need_cmd gpg
    need_cmd base64
    if [ -n "${NGINR_RELEASE_KEYDIR:-}" ]; then
        keydir=$NGINR_RELEASE_KEYDIR
        case "$keydir" in
            /*) ;;
            *) keydir="$(pwd -P)/$keydir" ;;
        esac
        check_outside_repo "$keydir" "release key directory"
        mkdir -p "$keydir"
    else
        keydir=$(mktemp -d "${TMPDIR:-/tmp}/nginr-release-keys.XXXXXX")
    fi
    keydir=$(CDPATH= cd -- "$keydir" && pwd -P)
    check_outside_repo "$keydir" "release key directory"
    chmod 700 "$keydir"

    materialize_secret NGINR_GPG_PRIVATE_KEY "$keydir/gpg-private.asc"
    materialize_secret NGINR_COSIGN_KEY "$keydir/cosign.key"
    materialize_secret NGINR_COSIGN_PUB "$keydir/cosign.pub"
    if grep -q 'ENCRYPTED' "$keydir/cosign.key"; then
        resolve_cosign_password > "$keydir/cosign-password"
        chmod 600 "$keydir/cosign-password"
        [ -s "$keydir/cosign-password" ] || die "NGINR_COSIGN_PASSWORD is empty"
    fi

    gnupg="$keydir/gnupg"
    mkdir -p "$gnupg"
    chmod 700 "$gnupg"
    printf 'pinentry-mode loopback\n' > "$gnupg/gpg.conf"
    printf 'allow-loopback-pinentry\n' > "$gnupg/gpg-agent.conf"

    resolve_passphrase > "$keydir/gpg-passphrase"
    chmod 600 "$keydir/gpg-passphrase"
    [ -s "$keydir/gpg-passphrase" ] || die "NGINR_GPG_PASSPHRASE is empty"
    gpg --homedir "$gnupg" --batch --yes --pinentry-mode loopback \
        --passphrase-file "$keydir/gpg-passphrase" \
        --import "$keydir/gpg-private.asc" >/dev/null 2>"$keydir/gpg-import.err" || true
    if ! gpg --homedir "$gnupg" --batch --with-colons --list-secret-keys 2>/dev/null | grep -q '^sec:'; then
        rm -f "$keydir/gpg-import.err"
        die "GPG import did not produce a secret key"
    fi
    rm -f "$keydir/gpg-import.err"
    printf 'nginr-passphrase-probe\n' > "$keydir/passphrase-probe"
    # Retry the same passphrase once before the CR fallback.
    # A single failed probe must not skip the original passphrase.
    if ! unlock_imported_key "$keydir" "$gnupg" &&
        ! unlock_imported_key "$keydir" "$gnupg"; then
        # A Windows CRLF passphrase file can make GnuPG keep the CR as part
        # of the secret. GitLab Masked variables cannot store that CR.
        cat "$keydir/gpg-passphrase" > "$keydir/gpg-passphrase.cr"
        printf '\r' >> "$keydir/gpg-passphrase.cr"
        chmod 600 "$keydir/gpg-passphrase.cr"
        if unlock_imported_key_with "$keydir" "$gnupg" "$keydir/gpg-passphrase.cr"; then
            mv "$keydir/gpg-passphrase.cr" "$keydir/gpg-passphrase"
        else
            rm -f "$keydir/gpg-passphrase.cr"
            die "NGINR_GPG_PASSPHRASE does not unlock the imported GPG key"
        fi
    fi
    rm -f "$keydir/passphrase-probe" "$keydir/passphrase-probe.sig" \
        "$keydir/passphrase-probe.err" "$keydir/gpg-passphrase.cr"

    printf 'export GNUPGHOME=%s\n' "$gnupg"
    printf 'export NGINR_COSIGN_KEY_REF=%s\n' "$keydir/cosign.key"
    printf 'export NGINR_COSIGN_PUB_REF=%s\n' "$keydir/cosign.pub"
    if [ -f "$keydir/gpg-passphrase" ]; then
        printf 'export NGINR_GPG_PASSPHRASE_FILE=%s\n' "$keydir/gpg-passphrase"
    fi
    if [ -f "$keydir/cosign-password" ]; then
        printf 'export NGINR_COSIGN_PASSWORD_FILE=%s\n' "$keydir/cosign-password"
    fi
}

docker_login() {
    need_cmd docker
    [ -n "${DOCKERHUB_USER:-}" ] || die "DOCKERHUB_USER is required"
    [ -n "${DOCKERHUB_TOKEN:-}" ] || die "DOCKERHUB_TOKEN is required"
    printf '%s' "$DOCKERHUB_TOKEN" | docker login --username "$DOCKERHUB_USER" --password-stdin
}

command_name=${1:-load}
case "$command_name" in
    -h|--help)
        usage
        exit 0
        ;;
    load)
        load_keys
        ;;
    docker-login)
        docker_login
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
