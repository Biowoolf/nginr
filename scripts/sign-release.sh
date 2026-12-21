#!/bin/sh
# Sign nginr release artifacts with operator-supplied, external key material.
#
# GitLab package jobs call this helper through scripts/ci-sign-packages.sh.
# It never generates, prints,
# stores or embeds key material, and it never uploads or publishes artifacts.
# The release key must live outside this checkout.
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/sign-release.sh [options] <command> <target>...

Sign nginr release artifacts with operator-supplied keys that live OUTSIDE
this repository. The script never generates, prints, stores or embeds key
material, and it never uploads or publishes artifacts.

Commands:
  deb <file>...          Detached OpenPGP signature <file>.asc for each .deb
                         (gpg --detach-sign, GPG key from GNUPGHOME).
  rpm <file>...          Embed an OpenPGP signature in each .rpm
                         (rpmsign --addsign, GPG key from GNUPGHOME).
  cosign-image <ref>...  cosign sign an OCI image reference.
                         Every ref must be digest-pinned (@sha256:<64 hex>).
  cosign-blob <file>...  cosign sign-blob each file; writes <file>.sigstore.json
                         (cosign v3.1.6). cosign v2 also prints a base64
                         signature to stdout, saved as <file>.sig.
  verify-image <ref>...  cosign verify an OCI image reference.

Options:
  --dry-run         validate keys, tools and targets; print commands; do not sign
  -h, --help        show this help
  --key-id ID       GPG key id/fingerprint (8-64 hex digits); default:
                    $NGINR_DEB_KEY_ID for deb, $NGINR_RPM_KEY_ID for rpm
  --gpg-home DIR    external GNUPGHOME with the secret key; default: $GNUPGHOME
  --key-ref REF     cosign --key value; default: $NGINR_COSIGN_KEY_REF.
                    A local file must be outside this repository; a KMS/Vault
                    style reference (scheme://...) is passed through unchanged.
  --pub-ref REF     cosign public key for verify-image; default:
                    $NGINR_COSIGN_PUB_REF (must be a file outside the repo).

Environment (never printed by this script):
  COSIGN_PASSWORD   optional; read directly by cosign for encrypted keys.
  NGINR_COSIGN_PASSWORD
                    optional; copied into COSIGN_PASSWORD when that is unset.
  NGINR_COSIGN_PASSWORD_FILE
                    optional; file with the cosign password. Used when
                    COSIGN_PASSWORD is unset.
  NGINR_GPG_PASSPHRASE
                    optional; unlocks a passphrase-protected GPG key.
                    The value is never printed.

A release key is never committed to this repository. The artifacts produced
here are only as trustworthy as the operator-provided key; this script does
not create, rotate or back up keys. Debian repository metadata signing
(InRelease/Release.gpg) is NOT done here. After signing, regenerate
dist/SHA256SUMS with scripts/release_checksums.py (it also hashes .asc/.sig).
EOF
}

die() {
    printf 'sign-release: error: %s\n' "$*" >&2
    exit 2
}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P)

command_name=
dry_run=0
key_id=
gpg_home=${GNUPGHOME:-}
cosign_key_ref=${NGINR_COSIGN_KEY_REF:-}
cosign_pub_ref=${NGINR_COSIGN_PUB_REF:-}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        --key-id)
            [ "$#" -ge 2 ] || die "--key-id needs a value"
            key_id=$2
            shift 2
            ;;
        --gpg-home)
            [ "$#" -ge 2 ] || die "--gpg-home needs a value"
            gpg_home=$2
            shift 2
            ;;
        --key-ref)
            [ "$#" -ge 2 ] || die "--key-ref needs a value"
            cosign_key_ref=$2
            shift 2
            ;;
        --pub-ref)
            [ "$#" -ge 2 ] || die "--pub-ref needs a value"
            cosign_pub_ref=$2
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            die "unknown option: $1 (try --help)"
            ;;
        *)
            break
            ;;
    esac
done

[ "$#" -ge 1 ] || { usage >&2; exit 2; }
command_name=$1
shift
[ "$#" -ge 1 ] || die "$command_name needs at least one target"

case "$command_name" in
    deb|rpm|cosign-image|cosign-blob|verify-image) ;;
    *) die "unknown command: $command_name (try --help)" ;;
esac

check_outside_repo() {
    case "$1" in
        "$repo_root"|"$repo_root"/*)
            die "$2 resolves inside the repository ($repo_root); use a path outside the checkout"
            ;;
    esac
}

require_external_key_ref() {
    _ref=$1
    _label=$2
    [ -n "$_ref" ] || die "$_label is required (set the environment variable or pass the option)"
    case "$_ref" in
        *://*) return 0 ;; # KMS/Vault reference, not a local file
    esac
    [ -f "$_ref" ] || die "$_label '$_ref' is not an existing file"
    [ -r "$_ref" ] || die "$_label '$_ref' is not readable"
    _dir=$(CDPATH= cd -- "$(dirname -- "$_ref")" && pwd -P) || die "cannot resolve directory of $_label '$_ref'"
    check_outside_repo "$_dir/$(basename -- "$_ref")" "$_label"
}

require_gpg_prereqs() {
    _format=$1
    _tool=$2
    _hint=$3

    [ -n "$gpg_home" ] || die "$_format signing needs GNUPGHOME or --gpg-home DIR pointing to an external GPG home with the secret key"
    [ -d "$gpg_home" ] || die "GPG home '$gpg_home' is not a directory"
    [ -r "$gpg_home" ] || die "GPG home '$gpg_home' is not readable"
    _resolved_gpg_home=$(CDPATH= cd -- "$gpg_home" && pwd -P) || die "cannot resolve GPG home '$gpg_home'"
    check_outside_repo "$_resolved_gpg_home" "GPG home"
    gpg_home=$_resolved_gpg_home

    case "$_format" in
        deb) _key_env=NGINR_DEB_KEY_ID ;;
        rpm) _key_env=NGINR_RPM_KEY_ID ;;
        *) _key_env=NGINR_KEY_ID ;;
    esac
    [ -n "$key_id" ] || die "$_format signing needs a GPG key id: set $_key_env or pass --key-id"
    case "$key_id" in
        *[!0-9A-Fa-f]*) die "GPG key id must be 8-64 hex digits (got '$key_id')" ;;
    esac
    if [ "${#key_id}" -lt 8 ] || [ "${#key_id}" -gt 64 ]; then
        die "GPG key id must be 8-64 hex digits (got '$key_id')"
    fi

    command -v gpg >/dev/null 2>&1 || die "gpg CLI is not in PATH"
    command -v "$_tool" >/dev/null 2>&1 || die "$_tool CLI is not in PATH ($_hint)"

    _listing=$(gpg --homedir "$gpg_home" --batch --list-secret-keys --with-colons -- "$key_id" 2>/dev/null) ||
        die "no secret key '$key_id' found in external GNUPGHOME '$gpg_home'"
    printf '%s\n' "$_listing" | grep -Eq '^(sec|ssb):' ||
        die "no secret key '$key_id' found in external GNUPGHOME '$gpg_home'"

    GNUPGHOME=$gpg_home
    export GNUPGHOME
}

gpg_passphrase_file() {
    if [ -n "${NGINR_GPG_PASSPHRASE_FILE:-}" ]; then
        [ -f "$NGINR_GPG_PASSPHRASE_FILE" ] ||
            die "NGINR_GPG_PASSPHRASE_FILE is not a readable file"
        _pass_dir=$(CDPATH= cd -- "$(dirname -- "$NGINR_GPG_PASSPHRASE_FILE")" && pwd -P) ||
            die "cannot resolve NGINR_GPG_PASSPHRASE_FILE"
        check_outside_repo "$_pass_dir/$(basename -- "$NGINR_GPG_PASSPHRASE_FILE")" \
            "GPG passphrase file"
        printf '%s\n' "$NGINR_GPG_PASSPHRASE_FILE"
        return 0
    fi
    if [ -n "${NGINR_GPG_PASSPHRASE:-}" ]; then
        _pass_file="$gpg_home/.nginr-passphrase"
        if [ -f "$NGINR_GPG_PASSPHRASE" ]; then
            tr -d '\r' < "$NGINR_GPG_PASSPHRASE" | awk 'NR==1 { printf "%s", $0 }' > "$_pass_file"
        else
            printf '%s' "$NGINR_GPG_PASSPHRASE" | tr -d '\r\n' > "$_pass_file"
        fi
        chmod 600 "$_pass_file"
        printf '%s\n' "$_pass_file"
    fi
}

# rpm 4.20 and 6 call a parametric %__gpg_sign_cmd and pass the package
# paths themselves. Replacing that macro leaves the path placeholders
# unexpanded, and the historical "gpg" argv0 word makes GnuPG treat the
# following flags as a filename. Extra args keep the distribution command.
rpm_uses_sign_extra_args() {
    command -v rpm >/dev/null 2>&1 || return 1
    rpm --showrc 2>/dev/null | grep -q '_gpg_sign_cmd_extra_args'
}

sign_one_rpm() {
    _target=$1
    _pass=$2
    if [ -n "$_pass" ]; then
        case "$_pass" in
            *[[:space:]]*) die "GPG passphrase file path must not contain whitespace" ;;
        esac
    fi
    if [ -n "$_pass" ] && rpm_uses_sign_extra_args; then
        run rpmsign --addsign --define "_gpg_name $key_id" \
            --define "_gpg_path $gpg_home" \
            --define "_gpg_digest_algo sha256" \
            --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $_pass" \
            "$_target"
    elif [ -n "$_pass" ]; then
        run rpmsign --addsign --define "_gpg_name $key_id" \
            --define "_gpg_path $gpg_home" \
            --define "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file $_pass --digest-algo sha256 -u %{_gpg_name} -sbo %{__signature_filename} %{__plaintext_filename}" \
            "$_target"
    else
        run rpmsign --addsign --define "_gpg_name $key_id" \
            --define "_gpg_path $gpg_home" "$_target"
    fi
}

gpg_detach_sign() {
    _out=$1
    _src=$2
    _pass=$(gpg_passphrase_file)
    if [ -n "$_pass" ]; then
        run gpg --homedir "$gpg_home" --batch --yes --pinentry-mode loopback \
            --passphrase-file "$_pass" --armor --detach-sign \
            --local-user "$key_id" --output "$_out" "$_src"
    else
        run gpg --homedir "$gpg_home" --batch --yes --armor --detach-sign \
            --local-user "$key_id" --output "$_out" "$_src"
    fi
}

check_target_file() {
    _file=$1
    _suffix=$2
    case "$_file" in
        -*) die "target must not start with '-': $_file" ;;
    esac
    [ -f "$_file" ] || die "not a regular file: $_file"
    [ -r "$_file" ] || die "file is not readable: $_file"
    case "$_file" in
        *"$_suffix") ;;
        *) die "expected a $_suffix file, got: $_file" ;;
    esac
}

check_digest_ref() {
    _ref=$1
    case "$_ref" in
        *@sha256:*) _digest=${_ref##*@sha256:} ;;
        *) die "image reference must be digest-pinned (@sha256:<64 hex>): $_ref" ;;
    esac
    case "$_digest" in
        ""|*[!0-9a-f]*) die "image reference digest must be 64 lowercase hex digits: $_ref" ;;
    esac
    [ "${#_digest}" -eq 64 ] || die "image reference digest must be 64 lowercase hex digits: $_ref"
}

# cosign reads COSIGN_PASSWORD. CI stores the same secret as
# NGINR_COSIGN_PASSWORD or as a file written by the key loader.
prepare_cosign_password() {
    _key=$1
    case "$_key" in
        *://*) return 0 ;;
    esac
    grep -q 'ENCRYPTED' "$_key" || return 0

    if [ -z "${COSIGN_PASSWORD+x}" ]; then
        if [ -n "${NGINR_COSIGN_PASSWORD_FILE:-}" ]; then
            [ -f "$NGINR_COSIGN_PASSWORD_FILE" ] ||
                die "NGINR_COSIGN_PASSWORD_FILE is not a readable file"
            _pass_dir=$(CDPATH= cd -- "$(dirname -- "$NGINR_COSIGN_PASSWORD_FILE")" && pwd -P) ||
                die "cannot resolve NGINR_COSIGN_PASSWORD_FILE"
            check_outside_repo "$_pass_dir/$(basename -- "$NGINR_COSIGN_PASSWORD_FILE")" \
                "cosign password file"
            COSIGN_PASSWORD=$(tr -d '\r' < "$NGINR_COSIGN_PASSWORD_FILE" | awk 'NR==1 { sub(/\n$/, ""); printf "%s", $0 }')
        elif [ -n "${NGINR_COSIGN_PASSWORD:-}" ]; then
            if [ -f "$NGINR_COSIGN_PASSWORD" ]; then
                COSIGN_PASSWORD=$(tr -d '\r' < "$NGINR_COSIGN_PASSWORD" | awk 'NR==1 { sub(/\n$/, ""); printf "%s", $0 }')
            else
                COSIGN_PASSWORD=$(printf '%s' "$NGINR_COSIGN_PASSWORD" | tr -d '\r\n')
            fi
        fi
    fi
    [ -n "${COSIGN_PASSWORD+x}" ] ||
        die "encrypted cosign key needs COSIGN_PASSWORD or NGINR_COSIGN_PASSWORD"
    export COSIGN_PASSWORD
}

run() {
    if [ "$dry_run" -eq 1 ]; then
        printf '+'
        for _arg in "$@"; do
            printf ' %s' "$_arg"
        done
        printf '\n'
    else
        "$@"
    fi
}

case "$command_name" in
    deb)
        key_id=${key_id:-${NGINR_DEB_KEY_ID:-}}
        for _target in "$@"; do
            check_target_file "$_target" .deb
        done
        require_gpg_prereqs deb gpg "gpg is part of GnuPG"
        for _target in "$@"; do
            gpg_detach_sign "$_target.asc" "$_target"
            run gpg --homedir "$gpg_home" --batch --verify "$_target.asc" "$_target"
        done
        ;;
    rpm)
        key_id=${key_id:-${NGINR_RPM_KEY_ID:-}}
        for _target in "$@"; do
            check_target_file "$_target" .rpm
        done
        require_gpg_prereqs rpm rpmsign "Fedora: dnf install rpm-sign; Debian/Ubuntu: rpm + rpmsign"
        _pass=$(gpg_passphrase_file)
        for _target in "$@"; do
            sign_one_rpm "$_target" "$_pass"
        done
        ;;
    cosign-image)
        require_external_key_ref "$cosign_key_ref" "cosign key reference (NGINR_COSIGN_KEY_REF or --key-ref)"
        prepare_cosign_password "$cosign_key_ref"
        command -v cosign >/dev/null 2>&1 || die "cosign CLI is not in PATH"
        for _ref in "$@"; do
            check_digest_ref "$_ref"
            run cosign sign --yes --key "$cosign_key_ref" "$_ref"
        done
        ;;
    cosign-blob)
        require_external_key_ref "$cosign_key_ref" "cosign key reference (NGINR_COSIGN_KEY_REF or --key-ref)"
        prepare_cosign_password "$cosign_key_ref"
        command -v cosign >/dev/null 2>&1 || die "cosign CLI is not in PATH"
        for _target in "$@"; do
            check_target_file "$_target" ""
        done
        for _target in "$@"; do
            if [ "$dry_run" -eq 1 ]; then
                printf '+ cosign sign-blob --yes --key %s --bundle %s %s\n' \
                    "$cosign_key_ref" "$_target.sigstore.json" "$_target"
            else
                _tmp_sig="$_target.sig.tmp.$$"
                if cosign sign-blob --yes --key "$cosign_key_ref" \
                    --bundle "$_target.sigstore.json" "$_target" > "$_tmp_sig"; then
                    # cosign v3 writes only the bundle. cosign v2 also prints
                    # the signature to stdout; keep it only when non-empty.
                    if [ -s "$_tmp_sig" ]; then
                        mv "$_tmp_sig" "$_target.sig"
                    else
                        rm -f "$_tmp_sig"
                    fi
                else
                    _status=$?
                    rm -f "$_tmp_sig"
                    exit "$_status"
                fi
            fi
        done
        ;;
    verify-image)
        require_external_key_ref "$cosign_pub_ref" "cosign public key (NGINR_COSIGN_PUB_REF or --pub-ref)"
        command -v cosign >/dev/null 2>&1 || die "cosign CLI is not in PATH"
        for _ref in "$@"; do
            check_digest_ref "$_ref"
            run cosign verify --key "$cosign_pub_ref" "$_ref"
        done
        ;;
esac
