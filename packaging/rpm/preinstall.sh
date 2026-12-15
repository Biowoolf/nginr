#!/bin/sh
# RPM %pre for nginr.  Create the unprivileged service account if it is absent.
set -eu

if getent group nginr >/dev/null 2>&1 && id -u nginr >/dev/null 2>&1; then
    exit 0
fi

if ! getent group nginr >/dev/null 2>&1; then
    groupadd --system nginr
fi
if ! id -u nginr >/dev/null 2>&1; then
    useradd --system --gid nginr --home-dir /var/lib/nginr \
        --no-create-home --shell /usr/sbin/nologin \
        --comment "nginr HTTP server" nginr
fi

exit 0
