#!/bin/sh
# RPM %preun for nginr.  $1 is 0 on erase and >= 1 on upgrade.
# Stop only on erase; upgrades leave a running process alone (restart it
# manually after upgrading).
set -eu

if [ "${1:-0}" = "0" ] && [ -d /run/systemd/system ] &&
    command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet nginr.service; then
        systemctl stop nginr.service >/dev/null 2>&1 || true
    fi
fi

exit 0
