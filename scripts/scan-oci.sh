#!/bin/sh
# Scan a local nginr OCI image with the pinned Trivy image.
# Does not push, sign, or print registry credentials.
set -eu

IMAGE=${1:-nginr:release-scan}
TRIVY_IMAGE=${NGINR_TRIVY_IMAGE:-aquasec/trivy@sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7}
SEVERITY=${NGINR_TRIVY_SEVERITY:-UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL}

if [ -z "$IMAGE" ]; then
  echo "image tag is required" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI was not found" >&2
  exit 2
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "image $IMAGE is not present locally" >&2
  exit 2
fi

exec docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  "$TRIVY_IMAGE" \
  image --scanners vuln --severity "$SEVERITY" --format table \
  "$IMAGE"
