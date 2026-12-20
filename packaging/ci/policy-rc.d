#!/bin/sh
# Local CI/container policy: refuse service start/stop from maintainer scripts.
# Exit 101 means "do not run the requested action".
exit 101
