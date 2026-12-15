#!/bin/sh
# RPM %postun for nginr.  Refresh systemd after the unit file is removed.
set -eu

if [ -d /run/systemd/system ] && [ -z "${container:-}" ] &&
    command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ "${1:-0}" = "0" ]; then
        systemctl reset-failed nginr.service >/dev/null 2>&1 || true
    fi
fi

exit 0
