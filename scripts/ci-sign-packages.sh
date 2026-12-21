#!/bin/sh
# Load GitLab release keys outside the checkout and sign built packages.
# Never prints key material, passphrases or tokens. Never publishes.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/ci-sign-packages.sh <deb|rpm> <package>...

Load GitLab release keys into a directory outside this repository, sign the
given packages and verify the signatures. Does not publish artifacts.

  deb   detached OpenPGP signature <file>.asc
  rpm   embedded OpenPGP signature via rpmsign

Required GitLab variables are the same as scripts/ci-load-release-keys.sh.
EOF
}

die() {
    printf 'ci-sign-packages: error: %s\n' "$*" >&2
    exit 2
}

if [ "${CI_DEBUG_TRACE:-}" = "true" ]; then
    die "refusing to load release keys while CI_DEBUG_TRACE is enabled"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)

command_name=${1:-}
case "$command_name" in
    -h|--help)
        usage
        exit 0
        ;;
    deb|rpm) ;;
    *)
        usage >&2
        exit 2
        ;;
esac
shift
[ "$#" -ge 1 ] || die "$command_name needs at least one package"

keydir=${NGINR_RELEASE_KEYDIR:-}
created_keydir=0
if [ -z "$keydir" ]; then
    keydir=$(mktemp -d "${TMPDIR:-/tmp}/nginr-release-keys.XXXXXX")
    created_keydir=1
fi
export NGINR_RELEASE_KEYDIR=$keydir

cleanup() {
    if [ "$created_keydir" -eq 1 ] && [ -n "${NGINR_RELEASE_KEYDIR:-}" ] && [ -d "$NGINR_RELEASE_KEYDIR" ]; then
        rm -rf "$NGINR_RELEASE_KEYDIR"
    fi
}
trap cleanup EXIT INT TERM

load_out=$(sh "$script_dir/ci-load-release-keys.sh" load) || die "release key loader failed"
# shellcheck disable=SC2086
eval "$load_out"

[ -n "${GNUPGHOME:-}" ] || die "loader did not export GNUPGHOME"
[ -d "$GNUPGHOME" ] || die "GNUPGHOME is not a directory"

listing=$(gpg --homedir "$GNUPGHOME" --batch --list-secret-keys --with-colons)
printf '%s\n' "$listing" | grep -Eq '^sec:' || die "imported GPG home has no secret key"

key_id=${NGINR_DEB_KEY_ID:-}
if [ "$command_name" = rpm ]; then
    key_id=${NGINR_RPM_KEY_ID:-$key_id}
fi
if [ -z "$key_id" ]; then
    key_id=$(printf '%s\n' "$listing" | awk -F: '/^fpr:/ {print $10; exit}')
fi
[ -n "$key_id" ] || die "cannot determine GPG key id"
export NGINR_DEB_KEY_ID=$key_id
export NGINR_RPM_KEY_ID=$key_id

sign_rpm_native() {
    sh "$script_dir/sign-release.sh" rpm "$@"
}

sign_rpm_docker() {
    command -v docker >/dev/null 2>&1 || die "rpmsign is not in PATH and docker is not available"
    [ -n "${NGINR_GPG_PASSPHRASE_FILE:-}" ] || die "loader did not export NGINR_GPG_PASSPHRASE_FILE"
    pkg_dir=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P)
    names=
    for pkg in "$@"; do
        pkg_real_dir=$(CDPATH= cd -- "$(dirname -- "$pkg")" && pwd -P)
        [ "$pkg_real_dir" = "$pkg_dir" ] || die "all rpm packages must be in one directory"
        names="$names $(basename -- "$pkg")"
    done
    docker run --rm \
        -v "$pkg_dir:/pkg" \
        -v "$GNUPGHOME:/gnupg-src:ro" \
        -v "${NGINR_GPG_PASSPHRASE_FILE}:/pass:ro" \
        -e NGINR_RPM_KEY_ID="$key_id" \
        -e NGINR_RPM_NAMES="$names" \
        fedora:41 \
        bash -lc '
            set -eu
            dnf install -y -q rpm-sign gnupg2 >/dev/null
            mkdir -p /tmp/gnupg
            cp -a /gnupg-src/. /tmp/gnupg/
            chmod 700 /tmp/gnupg
            pass=/tmp/nginr-pass
            cp /pass "$pass"
            chmod 600 "$pass"
            for name in $NGINR_RPM_NAMES; do
                rpmsign --addsign --define "_gpg_name $NGINR_RPM_KEY_ID" \
                    --define "_gpg_path /tmp/gnupg" \
                    --define "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file /tmp/nginr-pass --digest-algo sha256 -u %{_gpg_name} -sbo %{__signature_filename} %{__plaintext_filename}" \
                    "/pkg/$name"
            done
        '
}

case "$command_name" in
    deb)
        command -v gpg >/dev/null 2>&1 || die "gpg is not in PATH"
        sh "$script_dir/sign-release.sh" deb "$@"
        for pkg in "$@"; do
            [ -f "$pkg.asc" ] || die "deb signature was not written: $pkg.asc"
            gpg --homedir "$GNUPGHOME" --batch --verify "$pkg.asc" "$pkg" >/dev/null
        done
        ;;
    rpm)
        if command -v rpmsign >/dev/null 2>&1; then
            sign_rpm_native "$@"
        else
            sign_rpm_docker "$@"
        fi
        pub=$(mktemp "${TMPDIR:-/tmp}/nginr-release-pub.XXXXXX")
        gpg --homedir "$GNUPGHOME" --batch --armor --export "$key_id" > "$pub"
        if command -v rpm >/dev/null 2>&1; then
            rpmdb=$(mktemp -d "${TMPDIR:-/tmp}/nginr-rpmdb.XXXXXX")
            rpm --dbpath "$rpmdb" --import "$pub"
            for pkg in "$@"; do
                checked=$(rpm --dbpath "$rpmdb" --checksig "$pkg")
                printf '%s\n' "$checked" | grep -Eq 'signatures OK|Signature.*OK' ||
                    die "rpm signature check failed: $pkg"
                if printf '%s\n' "$checked" | grep -Eq 'NOT OK|NOKEY|UNTRUSTED'; then
                    die "rpm signature check failed: $pkg"
                fi
            done
            rm -rf "$rpmdb"
        elif command -v docker >/dev/null 2>&1; then
            pkg_dir=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P)
            names=
            for pkg in "$@"; do
                names="$names $(basename -- "$pkg")"
            done
            docker run --rm \
                -v "$pkg_dir:/pkg" \
                -v "$pub:/pub.asc:ro" \
                -e NGINR_RPM_NAMES="$names" \
                fedora:41 \
                bash -lc '
                    set -eu
                    rpmdb=/tmp/rpmdb
                    mkdir -p "$rpmdb"
                    rpm --dbpath "$rpmdb" --import /pub.asc
                    for name in $NGINR_RPM_NAMES; do
                        checked=$(rpm --dbpath "$rpmdb" --checksig "/pkg/$name")
                        printf "%s\n" "$checked" | grep -Eq "signatures OK|Signature.*OK"
                        if printf "%s\n" "$checked" | grep -Eq "NOT OK|NOKEY|UNTRUSTED"; then
                            exit 1
                        fi
                    done
                '
        else
            rm -f "$pub"
            die "cannot verify rpm signatures: rpm and docker are both missing"
        fi
        rm -f "$pub"
        ;;
esac

printf 'signed %s packages: %s\n' "$command_name" "$#"
