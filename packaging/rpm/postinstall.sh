#!/bin/sh
# RPM %post for nginr.  The package never enables or starts the service.
set -eu

NGINR_USER=nginr
NGINR_GROUP=nginr
STATE_DIR=/var/lib/nginr
LOG_DIR=/var/log/nginr
CONFIG=/etc/nginr/nginr.conf
BIN=/usr/sbin/nginr
TMPFILES=/usr/lib/tmpfiles.d/nginr.conf

if command -v systemd-tmpfiles >/dev/null 2>&1 && [ -r "$TMPFILES" ]; then
    systemd-tmpfiles --create "$TMPFILES" >/dev/null 2>&1 || true
fi
install -d -m 0750 -o "$NGINR_USER" -g "$NGINR_GROUP" \
    "$STATE_DIR" "$STATE_DIR/www" "$LOG_DIR"

if [ -x "$BIN" ] && [ -r "$CONFIG" ]; then
    # Run --test as nginr: it may create the configured log files.
    if command -v runuser >/dev/null 2>&1; then
        if ! runuser -u "$NGINR_USER" -- "$BIN" --test "$CONFIG" >/dev/null 2>&1; then
            echo "nginr: warning: '$BIN --test $CONFIG' failed; fix the configuration before starting the service" >&2
        fi
    elif command -v su >/dev/null 2>&1; then
        if ! su -s /bin/sh -c "$BIN --test $CONFIG" "$NGINR_USER" >/dev/null 2>&1; then
            echo "nginr: warning: '$BIN --test $CONFIG' failed; fix the configuration before starting the service" >&2
        fi
    else
        echo "nginr: warning: runuser/su not found; skipped 'nginr --test $CONFIG'" >&2
    fi
fi

echo "nginr: service was not enabled or started. Review $CONFIG, then run: systemctl enable --now nginr" >&2
exit 0
